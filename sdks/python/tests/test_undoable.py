import asyncio
import json
import os
import tempfile
import unittest

from sagad import (
    AsyncUndoContext,
    LeftoversReport,
    SagaRollbackError,
    UndoContext,
    scrub_any,
    scrub_text,
    undoable,
)
from sagad.verify import main as verify_main


class TestUndoableDecoratorAndRedaction(unittest.TestCase):
    def test_sync_lifo_rollback_and_idempotency(self) -> None:
        ledger = {"balance": 100, "ops": []}
        seen_keys: set[str] = set()

        def probe_balance() -> int:
            return ledger["balance"]

        def revert_grant(amount: int) -> None:
            ledger["balance"] -= amount
            ledger["ops"].append(f"revert:{amount}")

        @undoable(revert=revert_grant, probe=probe_balance, on_leftover="Adjust balance manually")
        def grant_credit(amount: int, call_key: str = "") -> int:
            if call_key and call_key in seen_keys:
                return ledger["balance"]
            if call_key:
                seen_keys.add(call_key)
            ledger["balance"] += amount
            ledger["ops"].append(f"grant:{amount}")
            return ledger["balance"]

        # Context dedupes repeated call_key and rolls back LIFO cleanly on exception.
        with self.assertRaises(RuntimeError):
            with UndoContext("billing"):
                grant_credit(50, call_key="k1")
                grant_credit(50, call_key="k1")  # deduped!
                grant_credit(25)
                raise RuntimeError("boom")

        self.assertEqual(ledger["balance"], 100)
        self.assertEqual(ledger["ops"], ["grant:50", "grant:25", "revert:25", "revert:50"])

    def test_partial_revert_failure_continues_unwinding_and_redacts_secrets(self) -> None:
        events: list[str] = []
        fake_stripe = "sk_" + "test_secret_abc_999"
        fake_bearer = "Bearer " + "tok_secret_bearer_888"

        def revert_a() -> None:
            events.append("revert_a")

        def revert_b_broken() -> None:
            raise RuntimeError(f"failed with {fake_bearer} and {fake_stripe}")

        @undoable(revert=revert_a)
        def step_a() -> str:
            events.append("step_a")
            return "a"

        @undoable(revert=revert_b_broken, on_leftover=f"Inspect key {fake_stripe}")
        def step_b() -> str:
            events.append("step_b")
            return "b"

        with self.assertRaises(SagaRollbackError) as ctx:
            with UndoContext("partial"):
                step_a()
                step_b()
                raise ValueError("downstream error")

        # Crucial invariant: failure in step_b MUST still revert earlier step_a!
        self.assertEqual(events, ["step_a", "step_b", "revert_a"])
        rep: LeftoversReport = ctx.exception.leftovers
        self.assertEqual(len(rep.undone), 1)
        self.assertEqual(len(rep.failed_undos), 1)
        rendered = rep.format_text()
        self.assertNotIn(fake_stripe, rendered)
        self.assertNotIn("tok_secret_bearer_888", rendered)
        self.assertIn("[REDACTED]", rendered)

    def test_async_gather_context_isolation_no_cross_task_leakage(self) -> None:
        async def _run() -> None:
            state = {"a": 0, "b": 0}

            async def revert_val(bucket: str, delta: int) -> None:
                await asyncio.sleep(0.01)
                state[bucket] -= delta

            @undoable(revert=revert_val)
            async def add_val(bucket: str, delta: int) -> int:
                await asyncio.sleep(0.01)
                state[bucket] += delta
                return state[bucket]

            async def task_fail() -> None:
                try:
                    async with AsyncUndoContext("task_a"):
                        await add_val("a", 10)
                        raise RuntimeError("task_a failed")
                except RuntimeError:
                    pass

            async def task_succeed() -> None:
                async with AsyncUndoContext("task_b"):
                    await add_val("b", 42)
                    await asyncio.sleep(0.02)

            await asyncio.gather(task_fail(), task_succeed())
            self.assertEqual(state["a"], 0)
            self.assertEqual(state["b"], 42)

        asyncio.run(_run())

    def test_scrub_text_and_any(self) -> None:
        raw = {
            "authorization": "tok_secret_val_12345",
            "msg": "postgresql://admin:pass123@db.local:5432/app " + "ghp_" + "secret123456",
        }
        cleaned = scrub_any(raw)
        self.assertEqual(cleaned["authorization"], "[REDACTED]")
        self.assertNotIn("pass123", cleaned["msg"])
        self.assertNotIn("secret123456", cleaned["msg"])
        self.assertEqual(scrub_text("xoxb" + "-123456789-abcdef"), "[REDACTED]")

    def test_verify_bridge_rejects_bad_args_and_runs_args_file(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            json.dump({"bad": 1}, fh)
            bad_path = fh.name
        try:
            rc = verify_main(["nonexistent_mod:fn", "--mode", "probe", "--args-file", bad_path])
            self.assertEqual(rc, 1)
        finally:
            os.unlink(bad_path)

    def test_sync_post_write_exception_with_probe_reverts_mutation(self) -> None:
        ledger = {"balance": 100}
        reverts: list[int] = []

        def probe_balance() -> int:
            return ledger["balance"]

        def revert_grant(amount: int) -> None:
            ledger["balance"] -= amount
            reverts.append(amount)

        @undoable(revert=revert_grant, probe=probe_balance)
        def grant_then_timeout(amount: int) -> int:
            ledger["balance"] += amount
            raise TimeoutError("HTTP 524 timeout after applying credit")

        with self.assertRaises(TimeoutError):
            with UndoContext("sync-post-write"):
                grant_then_timeout(45)

        self.assertEqual(reverts, [45])
        self.assertEqual(ledger["balance"], 100)

    def test_sync_pre_write_exception_with_probe_skips_revert(self) -> None:
        ledger = {"balance": 100}
        reverts: list[int] = []

        def probe_balance() -> int:
            return ledger["balance"]

        def revert_grant(amount: int) -> None:
            ledger["balance"] -= amount
            reverts.append(amount)

        @undoable(revert=revert_grant, probe=probe_balance)
        def fail_before_write(amount: int) -> int:
            raise TimeoutError("connection refused before write")

        with self.assertRaises(TimeoutError):
            with UndoContext("sync-pre-write"):
                fail_before_write(45)

        self.assertEqual(reverts, [])
        self.assertEqual(ledger["balance"], 100)

    def test_sync_post_write_exception_without_probe_emits_unknown_leftovers(self) -> None:
        ledger = {"balance": 100}
        events: list[str] = []

        def revert_a(amount: int) -> None:
            ledger["balance"] -= amount
            events.append(f"revert_a:{amount}")

        def revert_b(amount: int) -> None:
            ledger["balance"] -= amount
            events.append(f"revert_b:{amount}")

        @undoable(revert=revert_a)
        def step_a(amount: int) -> int:
            ledger["balance"] += amount
            return ledger["balance"]

        @undoable(revert=revert_b, on_leftover="Reconcile step_b manually")
        def step_b_timeout(amount: int) -> int:
            ledger["balance"] += amount
            raise TimeoutError("timeout after step_b write")

        with self.assertRaises(SagaRollbackError) as ctx:
            with UndoContext("sync-unknown-no-probe"):
                step_a(20)
                step_b_timeout(50)

        # Earlier committed step MUST still revert cleanly; uncertain step MUST emit UNKNOWN_STATE_AFTER_ERROR.
        self.assertEqual(events, ["revert_a:20"])
        self.assertEqual(ledger["balance"], 150)
        rep = ctx.exception.leftovers
        self.assertEqual(rep.reason_code, "UNKNOWN_STATE_AFTER_ERROR")
        self.assertIn("Reconcile step_b manually", rep.human_instructions)

    def test_sync_post_write_exception_without_probe_revert_on_uncertain_opt_in(self) -> None:
        ledger = {"balance": 100}

        def revert_grant(amount: int) -> None:
            ledger["balance"] -= amount

        @undoable(revert=revert_grant, revert_on_uncertain=True)
        def step_timeout(amount: int) -> int:
            ledger["balance"] += amount
            raise TimeoutError("timeout after write")

        with self.assertRaises(TimeoutError):
            with UndoContext("sync-opt-in"):
                step_timeout(30)

        self.assertEqual(ledger["balance"], 100)

    def test_async_post_write_exception_with_and_without_probe(self) -> None:
        async def _run() -> None:
            ledger = {"balance": 100}
            reverts: list[str] = []

            async def probe_bal() -> int:
                return ledger["balance"]

            async def revert_op(amount: int) -> None:
                ledger["balance"] -= amount
                reverts.append(f"reverted:{amount}")

            @undoable(revert=revert_op, probe=probe_bal)
            async def async_post_write_fail(amount: int) -> int:
                ledger["balance"] += amount
                raise TimeoutError("async timeout after write")

            with self.assertRaises(TimeoutError):
                async with AsyncUndoContext("async-probe"):
                    await async_post_write_fail(60)

            self.assertEqual(reverts, ["reverted:60"])
            self.assertEqual(ledger["balance"], 100)

            @undoable(revert=revert_op, on_leftover="Check async balance")
            async def async_no_probe_fail(amount: int) -> int:
                ledger["balance"] += amount
                raise TimeoutError("async timeout no probe")

            with self.assertRaises(SagaRollbackError) as ctx:
                async with AsyncUndoContext("async-no-probe"):
                    await async_no_probe_fail(75)

            self.assertEqual(ctx.exception.leftovers.reason_code, "UNKNOWN_STATE_AFTER_ERROR")
            self.assertEqual(ledger["balance"], 175)

        asyncio.run(_run())

    def test_standalone_sync_and_async_post_write_with_probe_reverts(self) -> None:
        sync_ledger = {"balance": 0}

        def sync_probe() -> int:
            return sync_ledger["balance"]

        def sync_revert(amount: int) -> None:
            sync_ledger["balance"] -= amount

        @undoable(revert=sync_revert, probe=sync_probe)
        def standalone_sync_credit(amount: int) -> int:
            sync_ledger["balance"] += amount
            raise TimeoutError("standalone sync timeout after write")

        with self.assertRaises(TimeoutError):
            standalone_sync_credit(100)
        self.assertEqual(sync_ledger["balance"], 0)

        async def _run_async() -> None:
            async_ledger = {"balance": 0}

            async def async_probe() -> int:
                return async_ledger["balance"]

            async def async_revert(amount: int) -> None:
                async_ledger["balance"] -= amount

            @undoable(revert=async_revert, probe=async_probe)
            async def standalone_async_credit(amount: int) -> int:
                async_ledger["balance"] += amount
                raise TimeoutError("standalone async timeout after write")

            with self.assertRaises(TimeoutError):
                await standalone_async_credit(100)
            self.assertEqual(async_ledger["balance"], 0)

        asyncio.run(_run_async())

    def test_multistep_lifo_with_second_step_timeout_and_probe_failure_redacts_secrets(self) -> None:
        ledger = {"balance": 0, "ops": []}
        fake_secret = "sk_" + "test_secret_probe_fail_123"

        def probe_bal() -> int:
            return ledger["balance"]

        def revert_op(amount: int) -> None:
            ledger["balance"] -= amount
            ledger["ops"].append(f"revert:{amount}")

        @undoable(revert=revert_op, probe=probe_bal)
        def step_credit(amount: int) -> int:
            ledger["balance"] += amount
            ledger["ops"].append(f"credit:{amount}")
            return ledger["balance"]

        @undoable(revert=revert_op, probe=probe_bal)
        def step_credit_then_timeout(amount: int) -> int:
            ledger["balance"] += amount
            ledger["ops"].append(f"credit_fail:{amount}")
            raise TimeoutError("step 2 timed out after write")

        with self.assertRaises(TimeoutError):
            with UndoContext("multi-lifo-uncertain"):
                step_credit(100)
                step_credit_then_timeout(50)

        self.assertEqual(ledger["balance"], 0)
        self.assertEqual(ledger["ops"], ["credit:100", "credit_fail:50", "revert:50", "revert:100"])

        # Test probe raising during recovery scrubs secrets and raises SagaRollbackError
        rev_events: list[str] = []

        def flaky_probe() -> int:
            if rev_events:
                raise RuntimeError(f"probe crashed with {fake_secret}")
            rev_events.append("pre_ok")
            return 0

        @undoable(revert=revert_op, probe=flaky_probe, on_leftover=f"Check secret {fake_secret}")
        def step_probe_raises(amount: int) -> int:
            raise TimeoutError("boom")

        with self.assertRaises(SagaRollbackError) as exc_ctx:
            with UndoContext("probe-raises-secret"):
                step_probe_raises(25)

        rendered = exc_ctx.exception.leftovers.format_text()
        self.assertEqual(exc_ctx.exception.leftovers.reason_code, "UNKNOWN_STATE_AFTER_ERROR")
        self.assertNotIn(fake_secret, rendered)
        self.assertIn("[REDACTED]", rendered)


if __name__ == "__main__":
    unittest.main()
