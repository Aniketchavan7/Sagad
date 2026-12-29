package verify

import (
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
)

// evalCompensationRule evaluates one or more &&-joined declarative equality/inequality
// predicates (e.g. "$.net_balance == 0 && $.has_reversal == true") against the
// baseline (s0Val) and post-undo (s2Val) states without arbitrary code eval.
// Uses exact math/big.Rat comparison for json.Number values.
func evalCompensationRule(rule string, s0Val, s2Val any) (bool, string, error) {
	trimmed := strings.TrimSpace(rule)
	if trimmed == "" {
		return false, "empty compensation rule", nil
	}
	clauses := strings.Split(trimmed, "&&")
	for _, rawClause := range clauses {
		clause := strings.TrimSpace(rawClause)
		if clause == "" {
			continue
		}
		var op string
		var parts []string
		switch {
		case strings.Contains(clause, "=="):
			op = "=="
			parts = strings.SplitN(clause, "==", 2)
		case strings.Contains(clause, "!="):
			op = "!="
			parts = strings.SplitN(clause, "!=", 2)
		default:
			return false, "", fmt.Errorf("unsupported compensation rule clause %q (expected == or !=)", clause)
		}
		lhsRaw := strings.TrimSpace(parts[0])
		rhsRaw := strings.TrimSpace(parts[1])

		lhs, ok := resolveCompOperand(lhsRaw, s0Val, s2Val)
		if !ok {
			return false, fmt.Sprintf("path %q missing in state", lhsRaw), nil
		}
		rhs, ok := resolveCompOperand(rhsRaw, s0Val, s2Val)
		if !ok {
			return false, fmt.Sprintf("path %q missing in state", rhsRaw), nil
		}
		equal := compValuesEqual(lhs, rhs)
		if (op == "==" && !equal) || (op == "!=" && equal) {
			return false, fmt.Sprintf("clause %q failed (got %v, want %s %v)", clause, lhs, op, rhs), nil
		}
	}
	return true, fmt.Sprintf("compensation rule %q satisfied", trimmed), nil
}

func resolveCompOperand(tok string, s0Val, s2Val any) (any, bool) {
	switch tok {
	case "true":
		return true, true
	case "false":
		return false, true
	case "null":
		return nil, true
	}
	if len(tok) >= 2 && ((tok[0] == '"' && tok[len(tok)-1] == '"') || (tok[0] == '\'' && tok[len(tok)-1] == '\'')) {
		return tok[1 : len(tok)-1], true
	}
	if _, ok := new(big.Rat).SetString(tok); ok {
		return json.Number(tok), true
	}

	root := s2Val
	path := tok
	switch {
	case strings.HasPrefix(path, "baseline."):
		root = s0Val
		path = strings.TrimPrefix(path, "baseline.")
	case strings.HasPrefix(path, "current."):
		path = strings.TrimPrefix(path, "current.")
	case strings.HasPrefix(path, "$."):
		path = strings.TrimPrefix(path, "$.")
	}
	return lookupDotPathAny(root, path)
}

func lookupDotPathAny(root any, path string) (any, bool) {
	cur := root
	for _, seg := range strings.Split(path, ".") {
		if seg == "" {
			continue
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[seg]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func compValuesEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == b
	}
	ra, aIsNum := toBigRat(a)
	rb, bIsNum := toBigRat(b)
	if aIsNum && bIsNum {
		return ra.Cmp(rb) == 0
	}
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) == string(bb)
}

func toBigRat(v any) (*big.Rat, bool) {
	switch x := v.(type) {
	case json.Number:
		r, ok := new(big.Rat).SetString(x.String())
		return r, ok
	case int:
		return big.NewRat(int64(x), 1), true
	case int64:
		return big.NewRat(x, 1), true
	case float64:
		return new(big.Rat).SetFloat64(x), true
	default:
		return nil, false
	}
}
