# main.py

import argparse
import sys
import os

from parser import load_rules_from_file  # Import hàm load_rules_from_file
from executor import Executor  # Import class Executor thay vì hàm
from evaluator import evaluate_rule
from reporter import (
    write_enhanced_json_report,
    write_enhanced_html_report
)

def main():
    parser = argparse.ArgumentParser(description="Windows CIS Scanner Audit")
    parser.add_argument("--rules", default="./rules/windows",
                        help="Directory containing .yml rule files")
    parser.add_argument("--json", default="./output/scan.json",
                        help="Path to JSON output file")
    parser.add_argument("--html", default="./output/report.html",
                        help="Path to HTML output file")
    parser.add_argument("--host", default="MyHost", help="Hostname override")
    parser.add_argument("--os", default="Windows 10", help="OS name override")
    parser.add_argument("--benchmark", default="",
                        help="(Optional) Benchmark name to display in reports")
    
    # --- THÊM CÁC THAM SỐ CHO KẾT NỐI TỪ XA ---
    parser.add_argument("--remote-host",
                        help="IP address or hostname of the remote machine to audit via SSH")
    parser.add_argument("--user",
                        help="Username for the SSH connection")
    parser.add_argument("--password",
                        help="Password for the SSH connection")

    args = parser.parse_args()

    # Khởi tạo Executor một lần duy nhất
    try:
        executor = Executor(
            host=args.remote_host,
            user=args.user,
            password=args.password
        )
    except ConnectionError as e:
        print(f"Could not initialize executor: {e}")
        sys.exit(1)

    # 1. Tự động phát hiện OS và chọn file rule
    try:
        detected_os = executor.get_os_version()
        selected_rule_file = None
        
        # Tìm file rule phù hợp trong thư mục
        if "windows 10" in detected_os.lower():
            selected_rule_file = os.path.join(args.rules, "cis_win10_enterprise.yml")
        elif "2012 r2" in detected_os.lower():
            selected_rule_file = os.path.join(args.rules, "cis_win2012r2.yml")
        elif "2016" in detected_os.lower():
            selected_rule_file = os.path.join(args.rules, "cis_win2016.yml")
        elif "2019" in detected_os.lower():
            selected_rule_file = os.path.join(args.rules, "cis_win2019.yml")
        # Thêm các điều kiện khác nếu cần

        if not selected_rule_file or not os.path.exists(selected_rule_file):
            raise ValueError(f"Could not find a matching rule file for detected OS: {detected_os}")
        
        print(f"INFO: Detected OS '{detected_os}'. Using rule file: {selected_rule_file}")
        all_rules = load_rules_from_file(selected_rule_file) 

    except Exception as e:
        print(f"Error loading rules: {e}")
        executor.close()
        sys.exit(1)

    # 2. Execute & Evaluate
    all_results = []
    for rule in all_rules:
        exec_results = []
        print(f"\nEvaluating Rule ID: {rule.id} - {rule.title}")
        for sub_rule in rule.rules:
            # Truyền đối tượng executor vào hàm execute_subrule
            
            r_exec = executor.execute_subrule(sub_rule)
            exec_results.append(r_exec)

        r_result = evaluate_rule(rule, exec_results)
        all_results.append(r_result)

    # Đóng kết nối SSH sau khi hoàn tất
    executor.close()

    # 3. Summaries
    passed_count = sum(1 for r in all_results if r.status == "PASS")
    failed_count = len(all_results) - passed_count
    print(f"\n--- SUMMARY ---")
    print(f"Passed: {passed_count}, Failed: {failed_count}")

    # 4. Ensure output folders exist
    os.makedirs(os.path.dirname(args.json), exist_ok=True)
    os.makedirs(os.path.dirname(args.html), exist_ok=True)

    # 5. Ghi reports
    write_enhanced_json_report(
        results=all_results, host=args.host, os_name=args.os,
        passed_count=passed_count, failed_count=failed_count,
        json_path=args.json, benchmark_name=args.benchmark
    )
    write_enhanced_html_report(
        results=all_results, host=args.host, os_name=args.os,
        passed_count=passed_count, failed_count=failed_count,
        html_path=args.html, benchmark_name=args.benchmark
    )

    print(f"JSON report saved to: {args.json}")
    print(f"HTML report saved to: {args.html}")

    # 6. Exit code
    sys.exit(1 if failed_count > 0 else 0)

if __name__ == "__main__":
    main()