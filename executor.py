# executor.py
import base64
import os
import subprocess
import sys
from typing import NamedTuple
import paramiko

# Bỏ import winreg ra ngoài cùng vì nó chỉ dùng cho Windows
if sys.platform.startswith("win"):
    import winreg

class ExecResult(NamedTuple):
    sub_rule: str
    value: str
    error: str

class Executor:
    """
    Class quản lý việc thực thi các sub-rule, hỗ trợ cả local và remote (SSH).
    """
    def __init__(self, host=None, user=None, password=None):
        self.is_remote = bool(host and user and password)
        self.ssh_client = None

        if self.is_remote:
            print(f"INFO: Executor is in REMOTE mode. Connecting to {host}...")
            try:
                self.ssh_client = paramiko.SSHClient()
                self.ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                self.ssh_client.connect(hostname=host, username=user, password=password, timeout=15)
                print("INFO: SSH connection successful.")
            except Exception as e:
                print(f"FATAL: SSH connection failed: {e}")
                raise ConnectionError(f"Could not connect to {host}: {e}")
        else:
            print("INFO: Executor is in LOCAL mode.")

    def execute_subrule(self, sub_rule: str) -> ExecResult:
            """Thực thi một sub-rule, trả về ExecResult."""
            sub_rule_norm = sub_rule.strip() 

            # Dùng .lower() chỉ để kiểm tra tiền tố, không thay đổi chuỗi gốc
            if sub_rule_norm.lower().startswith("not r:"):
                # Chuyển tiếp quy tắc registry mà không có "not "
                return self._read_registry("r:" + sub_rule_norm[len("not r:"):].strip())
            elif sub_rule_norm.lower().startswith("r:"):
                return self._read_registry(sub_rule_norm)
            elif sub_rule_norm.lower().startswith("f:"):
                return self._check_file(sub_rule_norm)
            elif sub_rule_norm.lower().startswith("cmd:"):
                return self._run_command(sub_rule_norm)
            else:
                return ExecResult(sub_rule, "", f"Unknown prefix in {sub_rule}")

    def _execute_remote_command(self, command):
        """
        Hàm helper để chạy lệnh qua SSH, có kiểm tra exit status code.
        """
        try:
            # exec_command trả về 3 đối tượng file-like
            stdin, stdout, stderr = self.ssh_client.exec_command(command, timeout=20)
            
            # Lấy channel để có thể kiểm tra exit status
            channel = stdout.channel
            
            # Chờ lệnh thực thi xong và lấy exit status
            # Đây là bước quan trọng nhất để xác định thành công/thất bại
            exit_status = channel.recv_exit_status()
            
            # Đọc output và error sau khi lệnh đã hoàn tất
            output = stdout.read().decode('utf-8', errors='ignore').strip()
            error = stderr.read().decode('utf-8', errors='ignore').strip()
            
            # Logic xử lý lỗi mới: Bất kỳ exit code nào khác 0 đều là lỗi
            if exit_status != 0:
                # Tạo một thông báo lỗi chi tiết để dễ dàng gỡ lỗi
                error_message = (
                    f"Remote command failed with exit code {exit_status}.\n"
                    f"Stderr: {error}\n"
                    f"Stdout: {output}"
                )
                return None, error_message.strip()
                
            # Nếu exit_status == 0, lệnh được coi là thành công
            return output, None
            
        except Exception as e:
            # Bắt các lỗi khác như timeout hoặc lỗi kết nối
            return None, f"SSH execution error: {e}"

    def _read_registry(self, sub_rule: str) -> ExecResult:
        """Đọc registry ở chế độ local hoặc remote."""
        rule_body = sub_rule[2:].strip()
        parts = rule_body.split("->")
        if len(parts) < 2:
            return ExecResult(sub_rule, "", "Invalid registry rule format: missing '->'")
        
        reg_path = parts[0].strip()
        value_name = parts[1].strip()

        if self.is_remote:
            # Chuẩn hóa các tên hive khác nhau thành định dạng PowerShell (HKLM:, HKCU:, ...)
            reg_path_ps = reg_path
            if reg_path.upper().startswith("HKEY_LOCAL_MACHINE"):
                reg_path_ps = "HKLM:" + reg_path[len("HKEY_LOCAL_MACHINE"):].lstrip("\\")
            elif reg_path.upper().startswith("HKLM"):
                reg_path_ps = "HKLM:" + reg_path[len("HKLM"):].lstrip("\\")
            elif reg_path.upper().startswith("HKEY_CURRENT_USER"):
                 reg_path_ps = "HKCU:" + reg_path[len("HKEY_CURRENT_USER"):].lstrip("\\")
            
            # Lệnh PowerShell để đọc registry, có kiểm tra lỗi tốt hơn
            # Dùng dấu ngoặc kép bên ngoài và  bên trong để tránh lỗi cú pháp
            value_name_escaped = value_name.replace("'", "''")
            command = f"powershell -Command \"try {{ $val = (Get-ItemProperty -Path '{reg_path_ps}' -Name '{value_name_escaped}' -ErrorAction Stop).'{value_name_escaped}'; if ($null -eq $val) {{ '' }} else {{ $val }} }} catch {{ '' }}\""
            
            output, error = self._execute_remote_command(command)
            
            if error:
                return ExecResult(sub_rule, "", f"Remote registry error: {error}")
            return ExecResult(sub_rule, str(output), "")
        else:
            # Logic đọc registry local (giữ nguyên không đổi)
            if not sys.platform.startswith("win"):
                return ExecResult(sub_rule, "", "Registry check not supported on non-Windows")
            
            hive_str, path_str = self._split_hive(reg_path)
            try:
                hive = self._get_hive(hive_str)
                with winreg.OpenKey(hive, path_str) as key:
                    val, regtype = winreg.QueryValueEx(key, value_name or None)
                return ExecResult(sub_rule, str(val), "")
            except Exception as e:
                return ExecResult(sub_rule, "", f"Local registry error: {e}")
            
    def _check_file(self, sub_rule: str) -> ExecResult:
        """Kiểm tra file ở chế độ local hoặc remote."""
        rule_body = sub_rule[2:].strip()
        parts = rule_body.split("->")
        file_path = parts[0].strip()

        if self.is_remote:
            # Dùng PowerShell để kiểm tra file tồn tại
            command = f'powershell -Command "Test-Path -Path \'{file_path}\'"'
            output, error = self._execute_remote_command(command)
            if error:
                return ExecResult(sub_rule, "", f"Remote file check error: {error}")
            
            if output.lower() == 'true':
                return ExecResult(sub_rule, "exists", "")
            else:
                return ExecResult(sub_rule, "missing", "")
        else:
            # Logic kiểm tra file local (như code gốc)
            if os.path.exists(file_path):
                return ExecResult(sub_rule, "exists", "")
            else:
                return ExecResult(sub_rule, "missing", "")

    def _run_command(self, sub_rule: str) -> ExecResult:
        """Chạy command ở chế độ local hoặc remote."""
        # tách lấy phần lệnh ra và bỏ tiền tố "cmd:"
        cmd_str = sub_rule[4:].strip()
        parts = cmd_str.split(" -> ", 1)
        cmd_to_execute = parts[0].strip()

        if self.is_remote:
            # Mã hóa lệnh PowerShell sang Base64 (UTF-16LE) để tránh lỗi cú pháp
            # khi chạy qua shell cmd.exe mặc định của SSH.
            encoded_cmd = base64.b64encode(cmd_to_execute.encode('utf-16-le')).decode('ascii')
            # Tạo lệnh cuối cùng, gọi powershell.exe một cách tường minh với -EncodedCommand
            final_command = f"powershell.exe -NoProfile -EncodedCommand {encoded_cmd}"
            # Thực thi lệnh đã được mã hóa
            output, error = self._execute_remote_command(final_command)
            if error:
                return ExecResult(sub_rule, "", f"Remote command error: {error}")
            print(f"Remote command output: {output}")
            return ExecResult(sub_rule, output, "")
        else:
            try:
                # Dùng powershell để nhất quán
                process = subprocess.run(
                    ["powershell.exe", "-Command", cmd_str],
                    capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=30
                )
                if process.returncode != 0 and not process.stdout:
                    return ExecResult(sub_rule, "", f"Local command error: {process.stderr}")
                return ExecResult(sub_rule, process.stdout.strip(), "")
            except Exception as e:
                return ExecResult(sub_rule, "", f"Local command error: {e}")
                
    def close(self):
        """Đóng kết nối SSH nếu có."""
        if self.is_remote and self.ssh_client:
            self.ssh_client.close()
            print("INFO: SSH connection closed.")

    # --- Các hàm helper cho registry local (lấy từ code gốc) ---
    def _split_hive(self, reg_path: str):
        parts = reg_path.split("\\", 1)
        return (parts[0], "") if len(parts) == 1 else (parts[0], parts[1])

    def _get_hive(self, hive_str: str):
        hive_str_up = hive_str.upper()
        if hive_str_up in ["HKLM", "HKEY_LOCAL_MACHINE"]: return winreg.HKEY_LOCAL_MACHINE
        if hive_str_up in ["HKCU", "HKEY_CURRENT_USER"]: return winreg.HKEY_CURRENT_USER
        if hive_str_up in ["HKU", "HKEY_USERS"]: return winreg.HKEY_USERS
        if hive_str_up in ["HKCR", "HKEY_CLASSES_ROOT"]: return winreg.HKEY_CLASSES_ROOT
        raise ValueError(f"Unsupported hive: {hive_str}")
    
    def get_os_version(self) -> str:
        """
        Tự động lấy tên hệ điều hành từ máy mục tiêu.
        """
        print("INFO: Detecting target OS version...")
        command = 'powershell -Command "(Get-CimInstance Win32_OperatingSystem).Caption"'
        
        if self.is_remote:
            output, error = self._execute_remote_command(command)
        else:
            # Chạy local
            try:
                process = subprocess.run(
                    ["powershell.exe", "-Command", command.replace('powershell -Command "', '')[:-1]],
                    capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=10
                )
                output = process.stdout.strip()
                error = process.stderr.strip()
            except Exception as e:
                output, error = None, str(e)

        if error or not output:
            print(f"WARN: Could not detect OS version. Error: {error}")
            return "Unknown OS" # Trả về giá trị dự phòng
        
        print(f"INFO: Detected OS: {output}")
        return output