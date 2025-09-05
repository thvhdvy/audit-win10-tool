# File: evaluator.py (Phiên bản Hoàn Thiện - Cần phải dùng phiên bản này)

import re
from typing import List
from executor import ExecResult
from sca_structs import Rule

class RuleResult:
    def __init__(self, rule_id: int, title: str, status: str, details: str, description: str, rationale: str, remediation: str, compliance, condition: str):
        self.rule_id, self.title, self.status, self.details, self.description, self.rationale, self.remediation, self.compliance, self.condition = \
        rule_id, title, status, details, description, rationale, remediation, compliance, condition

def evaluate_rule(rule: Rule, exec_results: List[ExecResult]) -> RuleResult:
    # Trả FAIL nếu no sub-rules hoặc missing fields
    if not exec_results:
        return RuleResult(rule.id, rule.title, "FAIL", "No sub-rules provided", rule.description, rule.rationale, rule.remediation, rule.compliance, rule.condition)
    # Đánh giá từng sub-rule
    passed_subrules = 0; 
    fail_reasons = []; 
    total = len(exec_results)
    for r in exec_results:# Duyệt qua từng sub-rule
        sub_pass, reason = evaluate_subrule(r)
        if sub_pass: passed_subrules += 1
        else: fail_reasons.append(f"[{r.sub_rule}] -> {reason}")
    cond = rule.condition.lower() if rule.condition else "all"
    passed = False
    # Kiểm tra điều kiện tổng thể
    if cond == "all": passed = (passed_subrules == total)
    elif cond == "any": passed = (passed_subrules > 0)
    elif cond == "none": passed = (passed_subrules == 0)
    status = "PASS" if passed else "FAIL"
    details = "; ".join(fail_reasons) if not passed and fail_reasons else f"{passed_subrules}/{total} sub-rules passed"
    return RuleResult(rule_id=rule.id, title=rule.title, status=status, details=details, description=rule.description, rationale=rule.rationale, remediation=rule.remediation, compliance=rule.compliance, condition=rule.condition)

def evaluate_subrule(exec_result: ExecResult) -> (bool, str):
    if exec_result.error: return False, f"Execution Error: {exec_result.error}"

    rule_str = exec_result.sub_rule.strip()
    value = exec_result.value.strip()
    is_not_logic = rule_str.lower().startswith("not ")
    rule_to_eval = rule_str[len("not "):].strip() if is_not_logic else rule_str
    
    parts = rule_to_eval.split(" -> ")
    
    is_complex_check = False
    
    if len(parts) > 1:
        # Lấy phần điều kiện cuối cùng
        last_part = parts[-1].strip().lower()
        # Nếu điều kiện bắt đầu bằng 'compare', 'r:', hoặc là 'exists'/'missing',
        # thì đây là một kiểm tra phức tạp (so sánh/regex/file).
        if last_part.startswith("compare") or last_part.startswith("r:") or last_part in ["exists", "missing"]:
            is_complex_check = True

    # Nếu đây là một kiểm tra phức tạp, hãy đánh giá nó.
    if is_complex_check:
        condition = parts[-1].strip()
        passed, reason = evaluate_condition_against_value(value, condition)
    # Ngược lại, đây là một kiểm tra tồn tại đơn giản.
    else:
        # Logic kiểm tra tồn tại cũ của bạn
        if "r:" in rule_to_eval.lower() and len(parts) == 1:
            passed = not bool(exec_result.error)
            reason = "Key/Path exists" if passed else "Key/Path does not exist"
        else:
            # Sửa đổi nhỏ: đối với cmd, kiểm tra tồn tại có nghĩa là lệnh đã chạy thành công và có output
            passed = bool(value)
            reason = "Exists and has output" if passed else "Does not exist or empty"

    # --- KẾT THÚC LOGIC MỚI ---
    
    # Áp dụng logic NOT nếu cần
    if is_not_logic:
        final_passed = not passed
        final_reason = f"NOT condition met ({reason})" if final_passed else f"NOT condition failed ({reason})"
        return final_passed, final_reason
        
    # Trả kết quả bình thường
    return passed, reason

def evaluate_condition_against_value(value: str, condition: str) -> (bool, str):
    match_compare = re.search(r"compare\s+([<>=!]+)\s+(\d+)", condition, re.IGNORECASE)
    if match_compare:
        operator, expected_num_str = match_compare.groups(); expected_num = int(expected_num_str)
        try:
            current_num = int(value); result = False
            ops = {'<=': lambda a,b:a<=b, '>=': lambda a,b:a>=b, '<': lambda a,b:a<b, '>': lambda a,b:a>b, '==': lambda a,b:a==b, '!=': lambda a,b:a!=b}
            if ops[operator](current_num, expected_num): return True, f"Value '{current_num}' satisfied '{operator} {expected_num}'"
            return False, f"Value '{current_num}' did not satisfy '{operator} {expected_num}'"
        except (ValueError, TypeError): return False, f"Could not compare value '{value}' as a number"
    if condition.lower().startswith("r:"):
        pattern_str = condition[2:]; is_true_regex = pattern_str.startswith('^') or pattern_str.endswith('$')
        if is_true_regex:
            if re.search(pattern_str, value, re.IGNORECASE): return True, f"Value '{value}' matched regex '{pattern_str}'"
            return False, f"Value '{value}' did not match regex '{pattern_str}'"
        else:
            normalized_value = ''.join(value.replace('\\', '').split()).lower()
            possible_patterns = pattern_str.split('|')
            for p in possible_patterns:
                normalized_p = ''.join(p.replace('\\\\', '').split()).lower()
                if normalized_p in normalized_value: return True, f"Value contains allowed pattern '{p.strip()}'."
            return False, f"Value '{value}' did not match any allowed patterns."
    if condition.lower() in ["exists", "missing"]:
        if value.lower() == condition.lower(): return True, f"File status is '{condition}' as expected."
        return False, f"File status is '{value}', but expected '{condition}'."
    if value.lower() == condition.lower():
        return True, f"Value '{value}' matched expected '{condition}'"
    return False, f"Value '{value}' did not match expected '{condition}'"