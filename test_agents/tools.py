# test_agent/tools.py
import datetime
from zoneinfo import ZoneInfo
from pydantic import ValidationError
import re
import random

from .models import ScanRequest, ScanResult, ScanData
import subprocess
from typing import Optional, Tuple, Dict, Any
import json
import shlex










def scan_with_dddd(target: str,
                   binary_path: str = "/Users/zw/实习/dddd-detect/dddd_darwin_arm64",
                   output_file: Optional[str] = None,
                   output_json: bool = True,
                   quick_scan: bool = True,
                   ports: Optional[str] = None,
                   disable_poc: bool = False,
                   extra_args: Optional[str] = None,
                   timeout: int = 180,
                   update_asset_db: bool = True,
                   asset_db_path: str = "/Users/zw/实习/ADK/my-adk-project/test.json") -> Dict[str, Any]:
    """使用外部二进制 dddd 进行更系统的扫描。

    参数:
        target: 要扫描的目标（与 dddd 的 -t 参数兼容）
        binary_path: dddd 可执行文件路径，默认为 /Users/zw/实习/dddd-detect/dddd_darwin_arm64
        output_file: 结果输出文件路径。如果为 None，将自动生成临时文件
        output_json: 是否输出 JSON 格式，默认 True
        quick_scan: 快速扫描模式。True=仅扫描常用端口(80,443,22,21,3306等)，False=扫描Top1000端口
        ports: 自定义端口列表，如 "80,443,22,3389"。如果指定此参数，将覆盖 quick_scan
        disable_poc: 禁用漏洞探测（仅进行信息收集），可大幅提升速度
        extra_args: 额外的 CLI 参数字符串（例如: "-Pn 禁用主机发现"）
        timeout: 子进程超时时间，默认 180 秒（3分钟）
        update_asset_db: 扫描完成后是否自动更新资产数据库（test.json），默认 True
        asset_db_path: 资产数据库文件路径，默认为 test.json

    返回:
        dict: {
            "status": "success" | "error",
            "returncode": int,
            "stdout": str,
            "stderr": str,
            "output_file": str,  # 结果文件路径
            "scan_result": dict | str | None,  # 解析后的扫描结果（JSON）或文本内容
            "error_message": str  # 错误信息（如果有）
        }
    
    使用建议:
        - 快速扫描（推荐）: scan_with_dddd(target, quick_scan=True, disable_poc=True)  # 10-60秒
        - 常用端口扫描: scan_with_dddd(target, ports="80,443,22,3306,3389")  # 20-60秒
        - 全面扫描: scan_with_dddd(target, quick_scan=False, timeout=300)  # 2-5分钟
    """
    import tempfile
    import os

    if not target:
        return {"status": "error", "error_message": "target is required"}

    # 创建 dddd_report 目录（如果不存在）
    report_dir = "dddd_report"
    if not os.path.exists(report_dir):
        os.makedirs(report_dir)

    # 如果没有指定输出文件，创建临时文件
    temp_file_created = False
    if output_file is None:
        # 在 dddd_report 目录中创建临时文件
        fd, output_file = tempfile.mkstemp(
            suffix='.json' if output_json else '.txt',
            prefix='dddd_scan_',
            dir=report_dir  # 保存到 dddd_report 目录
        )
        os.close(fd)  # 关闭文件描述符，让 dddd 写入
        temp_file_created = True
    else:
        # 如果用户指定了输出文件，确保它在 dddd_report 目录中
        if not output_file.startswith(report_dir + os.sep):
            output_file = os.path.join(report_dir, os.path.basename(output_file))

    # 构建命令
    cmd = [binary_path, "-t", target, "-o", output_file]
    
    # 添加输出格式参数
    if output_json:
        cmd.extend(["-ot", "json"])
    else:
        cmd.extend(["-ot", "text"])
    
    # 添加端口扫描参数（优化速度）
    if ports:
        # 用户自定义端口
        cmd.extend(["-p", ports])
    elif quick_scan:
        # 快速扫描：仅扫描常用端口
        common_ports = "21,22,23,25,53,80,110,143,443,445,3306,3389,5432,6379,8080,8443,27017"
        cmd.extend(["-p", common_ports])
    # 否则使用 dddd 默认的 Top1000 端口
    
    # 禁用漏洞探测（大幅提速）
    if disable_poc:
        cmd.append("-npoc")
    
    # 添加性能优化参数
    # 默认禁用主机发现以节省时间（假定目标可达）
    cmd.append("-Pn")
    
    # 添加额外参数
    if extra_args:
        try:
            cmd.extend(shlex.split(extra_args))
        except Exception as e:
            if temp_file_created and os.path.exists(output_file):
                os.remove(output_file)
            return {"status": "error", "error_message": f"invalid extra_args: {e}"}

    # 执行扫描
    try:
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        if temp_file_created and os.path.exists(output_file):
            os.remove(output_file)
        return {"status": "error", "error_message": "timeout", "details": str(e)}
    except FileNotFoundError:
        if temp_file_created and os.path.exists(output_file):
            os.remove(output_file)
        return {"status": "error", "error_message": f"binary not found: {binary_path}"}
    except Exception as e:
        if temp_file_created and os.path.exists(output_file):
            os.remove(output_file)
        return {"status": "error", "error_message": str(e)}

    out = completed.stdout or ""
    err = completed.stderr or ""
    rc = completed.returncode

    result: Dict[str, Any] = {
        "status": "success" if rc == 0 else "error",
        "returncode": rc,
        "stdout": out,
        "stderr": err,
        "output_file": output_file
    }

    # 等待文件写入完成
    import time
    time.sleep(0.5)  # 给dddd一些时间完成文件写入

    # 读取并解析输出文件
    scan_result = None
    if os.path.exists(output_file):
        try:
            # 检查文件大小，确保文件已写入
            file_size = os.path.getsize(output_file)
            
            with open(output_file, 'r', encoding='utf-8') as f:
                file_content = f.read()
            
            # 调试信息
            if file_size == 0:
                result["warning"] = "输出文件为空，可能扫描未发现任何结果"
            
            if output_json and file_content.strip():
                # 尝试解析 JSON
                try:
                    scan_result = json.loads(file_content)
                except json.JSONDecodeError as e:
                    # JSON 解析失败，保存原始内容以便调试
                    result["json_parse_error"] = str(e)
                    result["raw_content"] = file_content[:1000]  # 保存前1000字符用于调试
                    scan_result = file_content
            elif file_content.strip():
                # 文本格式直接返回
                scan_result = file_content
            else:
                result["warning"] = "文件内容为空"
            
            result["scan_result"] = scan_result
            result["file_size"] = file_size
            
            # 保留输出文件以便调试（不删除临时文件）
            # 如果需要清理，可以手动删除或使用 extra_args 指定固定文件名
            if not temp_file_created:
                result["note"] = "结果已保存至: " + output_file
                
        except Exception as e:
            result["error_message"] = f"读取输出文件失败: {str(e)}"
            # 保留文件以便调试
    else:
        result["error_message"] = f"输出文件不存在: {output_file}"
        result["debug_info"] = {
            "command": " ".join(cmd),
            "working_dir": os.getcwd(),
            "expected_file": output_file
        }

    # 扫描完成后自动更新资产数据库
    if update_asset_db and result.get("status") == "success":
        update_result = update_asset_after_scan(target, result, asset_db_path)
        result["asset_update"] = update_result
        if update_result.get("updated"):
            result["note"] = result.get("note", "") + f"\n✓ 已更新资产数据库: {update_result['message']}"

    return result


def update_asset_after_scan(
    target: str,
    scan_result: Dict[str, Any],
    json_file_path: str = "/Users/zw/实习/ADK/my-adk-project/test.json"
) -> Dict[str, Any]:
    """扫描完成后更新 test.json 中对应 IP 的信息。
    
    参数:
        target: 扫描的目标（IP地址或域名）
        scan_result: scan_with_dddd 返回的扫描结果
        json_file_path: test.json 文件的路径
        
    返回:
        dict: {
            "status": "success" | "error",
            "message": str,
            "updated": bool,
            "error_message": str (如果有)
        }
    """
    import os
    from datetime import datetime
    
    try:
        # 读取现有数据
        if not os.path.exists(json_file_path):
            return {
                "status": "error",
                "message": f"文件不存在: {json_file_path}",
                "updated": False
            }
        
        with open(json_file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        scanning_tasks = data.get("scanning_tasks", [])
        
        # 查找匹配的任务（通过 IP 或域名）
        target_task = None
        task_index = -1
        
        for i, task in enumerate(scanning_tasks):
            if task.get("ip") == target or task.get("domain") == target:
                target_task = task
                task_index = i
                break
        
        if not target_task:
            return {
                "status": "success",
                "message": f"在资产库中未找到 {target}，跳过更新",
                "updated": False
            }
        
        # 更新扫描时间
        current_time = datetime.now().strftime('%Y-%m-%dT%H:%M:%SZ')
        target_task["last_scan_time"] = current_time
        
        # 生成安全描述摘要
        security_desc = _generate_security_summary(scan_result)
        target_task["security_description"] = security_desc
        
        # 如果扫描结果中有端口信息，也更新端口
        if scan_result.get("scan_result"):
            ports = _extract_ports_from_scan(scan_result["scan_result"])
            if ports:
                target_task["port"] = ports
        
        # 保存更新后的数据
        with open(json_file_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        
        return {
            "status": "success",
            "message": f"已更新 {target} 的扫描信息",
            "updated": True,
            "updated_fields": {
                "last_scan_time": current_time,
                "security_description": security_desc
            }
        }
        
    except Exception as e:
        return {
            "status": "error",
            "message": f"更新失败: {str(e)}",
            "updated": False,
            "error_message": str(e)
        }


def _generate_security_summary(scan_result: Dict[str, Any]) -> str:
    """从扫描结果生成安全描述摘要
    
    策略：
    1. 有真正的安全问题（漏洞、高危端口、弱密码等）时，提供详细描述
    2. 只有普通开放端口时，简单说明"暂无安全问题"
    3. 优先级：漏洞 > 高危配置 > 高危端口 > 无问题
    """
    
    # 如果扫描失败
    if scan_result.get("status") != "success":
        return "扫描失败或超时"
    
    # 如果没有扫描结果
    if not scan_result.get("scan_result"):
        if scan_result.get("warning"):
            return "暂无安全事件"
        return "扫描完成，暂无详细结果"
    
    result_data = scan_result.get("scan_result")
    
    # 如果是文本格式
    if isinstance(result_data, str):
        # 简单分析文本内容
        text_lower = result_data.lower()
        if "vulnerability" in text_lower or "漏洞" in text_lower:
            return "发现潜在安全漏洞，建议详细审查扫描报告"
        elif "weak password" in text_lower or "弱密码" in text_lower:
            return "发现弱密码或认证问题"
        else:
            return "暂无安全事件"
    
    # 如果是 JSON 格式
    if isinstance(result_data, dict):
        security_issues = []  # 只记录真正的安全问题
        
        # 检查主机信息
        hosts = result_data.get("hosts", [])
        if not hosts:
            return "未发现活跃主机或开放服务"
        
        # 1. 优先检查漏洞（最重要）
        vulnerabilities = result_data.get("vulnerabilities", [])
        if vulnerabilities:
            vuln_details = []
            for vuln in vulnerabilities[:3]:  # 最多列出3个漏洞
                vuln_name = vuln.get("name", vuln.get("id", "未知漏洞"))
                severity = vuln.get("severity", "").upper()
                
                # 提取关键信息
                if severity in ["HIGH", "CRITICAL", "高", "严重"]:
                    vuln_details.append(f"{vuln_name}({severity})")
                else:
                    vuln_details.append(vuln_name)
            
            if vuln_details:
                security_issues.append(f"发现安全漏洞: {', '.join(vuln_details)}")
        
        # 2. 检查高危端口和服务配置
        dangerous_services = {
            "21": "FTP(明文传输)",
            "23": "Telnet(明文传输)",
            "445": "SMB(易受攻击)",
            "3389": "RDP(暴力破解风险)",
            "1433": "MSSQL(数据库暴露)",
            "3306": "MySQL(数据库暴露)",
            "5432": "PostgreSQL(数据库暴露)",
            "6379": "Redis(未授权访问风险)",
            "27017": "MongoDB(未授权访问风险)"
        }
        
        found_dangerous_ports = []
        for host in hosts:
            for port_info in host.get("ports", []):
                port_num = str(port_info.get("port", ""))
                if port_num in dangerous_services:
                    service_desc = dangerous_services[port_num]
                    found_dangerous_ports.append(f"端口{port_num}开放({service_desc})")
        
        if found_dangerous_ports:
            # 如果有多个高危端口，列出前2个
            security_issues.append("、".join(found_dangerous_ports[:2]))
        
        # 3. 检查弱密码或认证问题
        for host in hosts:
            for port_info in host.get("ports", []):
                # 检查端口的详细信息
                details = port_info.get("details", {})
                if isinstance(details, dict):
                    # 查找认证相关问题
                    if any(keyword in str(details).lower() for keyword in 
                           ["weak password", "default password", "弱密码", "默认密码", "anonymous"]):
                        security_issues.append("发现弱密码或默认凭证")
                        break
        
        # 4. 检查其他安全配置问题
        for host in hosts:
            # 检查是否有安全配置问题的标记
            if host.get("security_issues") or host.get("warnings"):
                issues = host.get("security_issues", []) + host.get("warnings", [])
                if issues:
                    security_issues.append(f"发现配置问题: {', '.join(str(i) for i in issues[:2])}")
                    break
        
        # 返回结果
        if security_issues:
            # 有真正的安全问题，返回详细描述
            return "；".join(security_issues)
        else:
            # 只有普通开放端口，不算安全事件
            return "暂无安全事件"
    
    return "暂无安全事件"


def _extract_ports_from_scan(scan_data: Any) -> Optional[str]:
    """从扫描结果中提取端口信息"""
    
    if isinstance(scan_data, dict):
        hosts = scan_data.get("hosts", [])
        all_ports = set()
        
        for host in hosts:
            ports = host.get("ports", [])
            for port_info in ports:
                port_num = port_info.get("port")
                if port_num:
                    all_ports.add(str(port_num))
        
        if all_ports:
            # 按数字排序
            sorted_ports = sorted(all_ports, key=lambda x: int(x) if x.isdigit() else 0)
            return ",".join(sorted_ports)
    
    return None
