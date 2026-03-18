# test_agents/search_agent.py

from google.adk.agents import Agent
from google.adk.models.lite_llm import LiteLlm
import os
from dotenv import load_dotenv
import json
from datetime import datetime, timedelta
from typing import List, Dict, Any

# 读取 .env（如存在）
load_dotenv()

# 使用与主 agent 相同的 model 配置（兼容 _LITELLM_API_KEY）
_API_KEY = os.environ.get("LITELLM_API_KEY") or os.environ.get("_LITELLM_API_KEY")
if not _API_KEY:
    raise EnvironmentError(
        "未检测到 API Key。请在项目根目录创建 .env 并写入 LITELLM_API_KEY=your-api-key，\n"
        "或在 shell 中持久化：echo 'export LITELLM_API_KEY=your-api-key' >> ~/.zshrc && source ~/.zshrc"
    )

model = LiteLlm(
    model="gpt-5",
    api_base="https://chat.noc.pku.edu.cn/v1",
    api_key=_API_KEY,
    temperature=1
)


def search_high_priority_ips(json_file_path: str = "/Users/zw/实习/ADK/my-adk-project/test.json") -> dict:
    """查找优先级高的IP地址（存在安全问题的IP）。
    
    参数:
        json_file_path (str): test.json 文件的路径
        
    返回:
        dict: {
            "status": "success" | "error",
            "data": List[Dict] - 符合条件的任务列表,
            "summary": str - 查找结果摘要,
            "error_message": str - 错误信息（如果有）
        }
    """
    try:
        with open(json_file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        scanning_tasks = data.get("scanning_tasks", [])
        
        # 查找存在安全问题的IP（security_description 不是"暂无安全事件"或类似的）
        high_priority_tasks = []
        for task in scanning_tasks:
            security_desc = task.get("security_description", "").lower()
            # 判断是否有安全问题的关键词
            risk_keywords = ["风险", "威胁", "漏洞", "暴露", "破解", "开放", "失败登录"]
            if any(keyword in security_desc for keyword in risk_keywords) or \
               (security_desc and "暂无" not in security_desc and "无安全事件" not in security_desc and "正常" not in security_desc):
                high_priority_tasks.append(task)
        
        if not high_priority_tasks:
            summary = "未找到存在安全问题的IP地址，所有资产状态良好。"
        else:
            summary = f"找到 {len(high_priority_tasks)} 个存在安全问题的IP地址：\n"
            for task in high_priority_tasks:
                summary += f"- {task['ip']} ({task['domain']}): {task['security_description']}\n"
        
        return {
            "status": "success",
            "data": high_priority_tasks,
            "summary": summary,
            "count": len(high_priority_tasks)
        }
        
    except FileNotFoundError:
        return {
            "status": "error",
            "error_message": f"文件未找到: {json_file_path}",
            "data": [],
            "summary": ""
        }
    except json.JSONDecodeError as e:
        return {
            "status": "error",
            "error_message": f"JSON 解析错误: {str(e)}",
            "data": [],
            "summary": ""
        }
    except Exception as e:
        return {
            "status": "error",
            "error_message": f"查找过程中出错: {str(e)}",
            "data": [],
            "summary": ""
        }


def search_not_scanned_recently(days: int = 7, json_file_path: str = "/Users/zw/实习/ADK/my-adk-project/test.json") -> dict:
    """查找超过指定天数没有扫描过的IP地址。
    
    参数:
        days (int): 天数阈值，默认为7天
        json_file_path (str): test.json 文件的路径
        
    返回:
        dict: {
            "status": "success" | "error",
            "data": List[Dict] - 符合条件的任务列表,
            "summary": str - 查找结果摘要,
            "error_message": str - 错误信息（如果有）
        }
    """
    try:
        with open(json_file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        scanning_tasks = data.get("scanning_tasks", [])
        
        # 计算阈值时间
        threshold_time = datetime.now() - timedelta(days=days)
        
        # 查找超过指定天数未扫描的IP
        not_scanned_tasks = []
        for task in scanning_tasks:
            last_scan_str = task.get("last_scan_time", "")
            try:
                # 解析 ISO 格式时间
                last_scan_time = datetime.fromisoformat(last_scan_str.replace('Z', '+00:00'))
                # 转换为本地时间进行比较（移除时区信息）
                last_scan_time = last_scan_time.replace(tzinfo=None)
                
                if last_scan_time < threshold_time:
                    days_ago = (datetime.now() - last_scan_time).days
                    task_with_days = task.copy()
                    task_with_days['days_since_last_scan'] = days_ago
                    not_scanned_tasks.append(task_with_days)
            except (ValueError, AttributeError):
                # 如果时间格式有问题，跳过这个任务
                continue
        
        if not not_scanned_tasks:
            summary = f"所有IP地址在最近 {days} 天内都进行过扫描。"
        else:
            summary = f"找到 {len(not_scanned_tasks)} 个超过 {days} 天未扫描的IP地址：\n"
            for task in not_scanned_tasks:
                summary += f"- {task['ip']} ({task['domain']}): 上次扫描于 {task['last_scan_time']}，已过 {task['days_since_last_scan']} 天\n"
        
        return {
            "status": "success",
            "data": not_scanned_tasks,
            "summary": summary,
            "count": len(not_scanned_tasks),
            "threshold_days": days
        }
        
    except FileNotFoundError:
        return {
            "status": "error",
            "error_message": f"文件未找到: {json_file_path}",
            "data": [],
            "summary": ""
        }
    except json.JSONDecodeError as e:
        return {
            "status": "error",
            "error_message": f"JSON 解析错误: {str(e)}",
            "data": [],
            "summary": ""
        }
    except Exception as e:
        return {
            "status": "error",
            "error_message": f"查找过程中出错: {str(e)}",
            "data": [],
            "summary": ""
        }


def search_ips_by_criteria(criteria: str, json_file_path: str = "/Users/zw/实习/ADK/my-adk-project/test.json") -> dict:
    """根据通用查询条件搜索IP地址。
    
    支持的查询类型：
    - "所有资产" 或 "全部资产": 查找所有IP资产
    - "安全问题" 或 "高优先级": 查找存在安全问题的IP
    - "最近N天未扫描": 查找长时间未扫描的IP（N为天数）
    - "端口XXXX开放": 查找开放特定端口的IP
    - "域名包含XXX": 查找域名包含特定字符串的IP
    
    参数:
        criteria (str): 查询条件描述
        json_file_path (str): test.json 文件的路径
        
    返回:
        dict: 查找结果
    """
    criteria_lower = criteria.lower()
    
    # 判断查询类型
    if "所有" in criteria or "全部" in criteria or "所有资产" in criteria or "全部资产" in criteria or "列出" in criteria:
        return search_all_assets(json_file_path)
    
    elif "安全问题" in criteria or "高优先级" in criteria or "风险" in criteria:
        return search_high_priority_ips(json_file_path)
    
    elif "未扫描" in criteria or "没扫描" in criteria or "没有扫描" in criteria:
        # 提取天数
        import re
        days_match = re.search(r'(\d+)\s*天', criteria)
        days = int(days_match.group(1)) if days_match else 7
        return search_not_scanned_recently(days, json_file_path)
    
    elif "端口" in criteria:
        # 查找特定端口
        import re
        port_match = re.search(r'端口[：:]*\s*(\d+)', criteria)
        if port_match:
            port = port_match.group(1)
            return _search_by_port(port, json_file_path)
    
    elif "域名" in criteria:
        # 查找域名包含特定字符串
        import re
        domain_match = re.search(r'域名.*?包含[：:]*\s*([^\s]+)', criteria)
        if domain_match:
            domain_keyword = domain_match.group(1)
            return _search_by_domain(domain_keyword, json_file_path)
    
    else:
        return {
            "status": "error",
            "error_message": f"无法识别的查询条件: {criteria}。支持的查询类型：安全问题、最近N天未扫描、端口开放、域名包含",
            "data": [],
            "summary": ""
        }


def _search_by_port(port: str, json_file_path: str) -> dict:
    """根据端口号搜索IP（内部辅助函数）"""
    try:
        with open(json_file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        scanning_tasks = data.get("scanning_tasks", [])
        matched_tasks = []
        
        for task in scanning_tasks:
            ports = task.get("port", "").split(',')
            if port in [p.strip() for p in ports]:
                matched_tasks.append(task)
        
        if not matched_tasks:
            summary = f"未找到开放端口 {port} 的IP地址。"
        else:
            summary = f"找到 {len(matched_tasks)} 个开放端口 {port} 的IP地址：\n"
            for task in matched_tasks:
                summary += f"- {task['ip']} ({task['domain']}): 开放端口 {task['port']}\n"
        
        return {
            "status": "success",
            "data": matched_tasks,
            "summary": summary,
            "count": len(matched_tasks)
        }
    except Exception as e:
        return {
            "status": "error",
            "error_message": str(e),
            "data": [],
            "summary": ""
        }


def _search_by_domain(keyword: str, json_file_path: str) -> dict:
    """根据域名关键词搜索IP（内部辅助函数）"""
    try:
        with open(json_file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        scanning_tasks = data.get("scanning_tasks", [])
        matched_tasks = []
        
        for task in scanning_tasks:
            domain = task.get("domain", "")
            if keyword.lower() in domain.lower():
                matched_tasks.append(task)
        
        if not matched_tasks:
            summary = f"未找到域名包含 '{keyword}' 的IP地址。"
        else:
            summary = f"找到 {len(matched_tasks)} 个域名包含 '{keyword}' 的IP地址：\n"
            for task in matched_tasks:
                summary += f"- {task['ip']} ({task['domain']})\n"
        
        return {
            "status": "success",
            "data": matched_tasks,
            "summary": summary,
            "count": len(matched_tasks)
        }
    except Exception as e:
        return {
            "status": "error",
            "error_message": str(e),
            "data": [],
            "summary": ""
        }


def search_all_assets(json_file_path: str = "/Users/zw/实习/ADK/my-adk-project/test.json") -> dict:
    """查找所有资产IP地址。
    
    参数:
        json_file_path (str): test.json 文件的路径
        
    返回:
        dict: {
            "status": "success" | "error",
            "data": List[Dict] - 所有资产列表,
            "summary": str - 资产摘要,
            "statistics": dict - 统计信息,
            "error_message": str - 错误信息（如果有）
        }
    """
    try:
        with open(json_file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        scanning_tasks = data.get("scanning_tasks", [])
        
        if not scanning_tasks:
            return {
                "status": "success",
                "data": [],
                "summary": "资产库中暂无任何资产。",
                "count": 0,
                "statistics": {}
            }
        
        # 统计信息
        total_count = len(scanning_tasks)
        
        # 统计安全问题
        has_security_issues = 0
        for task in scanning_tasks:
            security_desc = task.get("security_description", "").lower()
            risk_keywords = ["风险", "威胁", "漏洞", "暴露", "破解", "开放", "失败登录"]
            if any(keyword in security_desc for keyword in risk_keywords) or \
               (security_desc and "暂无" not in security_desc and "无安全事件" not in security_desc and "正常" not in security_desc):
                has_security_issues += 1
        
        # 统计最近扫描时间
        now = datetime.now()
        scanned_recently = 0  # 7天内扫描的
        scanned_long_ago = 0  # 超过7天未扫描的
        
        for task in scanning_tasks:
            try:
                last_scan_str = task.get("last_scan_time", "")
                last_scan_time = datetime.fromisoformat(last_scan_str.replace('Z', '+00:00'))
                last_scan_time = last_scan_time.replace(tzinfo=None)
                days_ago = (now - last_scan_time).days
                
                if days_ago <= 7:
                    scanned_recently += 1
                else:
                    scanned_long_ago += 1
            except:
                pass
        
        # 收集所有开放的端口
        all_ports = set()
        for task in scanning_tasks:
            ports = task.get("port", "").split(',')
            for port in ports:
                port = port.strip()
                if port:
                    all_ports.add(port)
        
        # 构建摘要
        summary = f"资产库共有 {total_count} 个IP资产：\n\n"
        summary += "【资产列表】\n"
        for i, task in enumerate(scanning_tasks, 1):
            summary += f"{i}. {task['ip']} ({task['domain']})\n"
            summary += f"   端口: {task.get('port', 'N/A')}\n"
            summary += f"   上次扫描: {task.get('last_scan_time', 'N/A')}\n"
            summary += f"   安全状态: {task.get('security_description', 'N/A')}\n"
        
        summary += f"\n【统计信息】\n"
        summary += f"- 总资产数量: {total_count}\n"
        summary += f"- 存在安全问题: {has_security_issues} 个\n"
        summary += f"- 7天内已扫描: {scanned_recently} 个\n"
        summary += f"- 超过7天未扫描: {scanned_long_ago} 个\n"
        summary += f"- 开放端口种类: {len(all_ports)} 种 ({', '.join(sorted(all_ports, key=lambda x: int(x) if x.isdigit() else 0))})\n"
        
        statistics = {
            "total_count": total_count,
            "has_security_issues": has_security_issues,
            "scanned_recently": scanned_recently,
            "scanned_long_ago": scanned_long_ago,
            "unique_ports": list(all_ports)
        }
        
        return {
            "status": "success",
            "data": scanning_tasks,
            "summary": summary,
            "count": total_count,
            "statistics": statistics
        }
        
    except FileNotFoundError:
        return {
            "status": "error",
            "error_message": f"文件未找到: {json_file_path}",
            "data": [],
            "summary": "",
            "statistics": {}
        }
    except json.JSONDecodeError as e:
        return {
            "status": "error",
            "error_message": f"JSON 解析错误: {str(e)}",
            "data": [],
            "summary": "",
            "statistics": {}
        }
    except Exception as e:
        return {
            "status": "error",
            "error_message": f"查找过程中出错: {str(e)}",
            "data": [],
            "summary": "",
            "statistics": {}
        }


# 创建 search_agent
search_agent = Agent(
    name="search_agent",
    model=model,
    description=(
        "我是IP资产搜索助手，可以帮你从资产库中查找符合特定条件的IP地址。"
        "我可以查找：1) 所有资产；2) 存在安全问题的IP；3) 长时间未扫描的IP；4) 开放特定端口的IP；5) 特定域名的IP。"
    ),
    tools=[
        search_all_assets,
        search_high_priority_ips,
        search_not_scanned_recently,
        search_ips_by_criteria
    ],
)
