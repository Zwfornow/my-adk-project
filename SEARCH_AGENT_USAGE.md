# Search Agent 使用说明

## 功能概述

`search_agent` 是一个智能IP资产搜索助手，可以从 `test.json` 文件中查找符合特定条件的IP地址。它与 `detect_agent` 配合使用，实现"搜索 → 扫描 → 整合回复"的完整工作流。

## 主要功能

### 0. 查找所有资产（新增）
获取资产库中的所有IP地址及统计信息。

**函数**: `search_all_assets(json_file_path)`

**示例查询**:
- "显示所有资产"
- "列出全部IP"
- "资产清单"
- "有哪些资产？"

**返回信息**:
- 所有IP资产列表
- 总资产数量
- 存在安全问题的数量
- 扫描时间统计
- 开放端口种类统计

### 1. 查找存在安全问题的IP
识别资产库中存在安全风险的IP地址。

**函数**: `search_high_priority_ips(json_file_path)`

**示例查询**:
- "资产中有安全问题的有哪些？"
- "哪些IP存在安全风险？"
- "高优先级的IP有哪些？"

### 2. 查找长时间未扫描的IP
查找最近N天内没有进行安全扫描的IP地址。

**函数**: `search_not_scanned_recently(days, json_file_path)`

**示例查询**:
- "最近7天没有扫描的IP有哪些？"
- "超过5天未扫描的资产"
- "很久没检查的IP"

### 3. 按端口查找IP
查找开放特定端口的IP地址。

**示例查询**:
- "端口3306开放的IP有哪些？"
- "哪些资产开放了22端口？"

### 4. 按域名查找IP
查找域名包含特定关键词的IP地址。

**示例查询**:
- "域名包含example的IP"
- "server相关的域名有哪些？"

### 5. 通用搜索
使用自然语言描述查询条件。

**函数**: `search_ips_by_criteria(criteria, json_file_path)`

## 使用方法

### 方法1: 直接调用函数

```python
from test_agents.search_agent import (
    search_all_assets,
    search_high_priority_ips,
    search_not_scanned_recently,
    search_ips_by_criteria
)

# 查找所有资产
result = search_all_assets()
print(result["summary"])
print(result["statistics"])  # 统计信息

# 查找存在安全问题的IP
result = search_high_priority_ips()
print(result["summary"])

# 查找7天未扫描的IP
result = search_not_scanned_recently(days=7)
print(result["summary"])

# 通用搜索
result = search_ips_by_criteria("资产中有安全问题的有哪些")
print(result["summary"])

# 搜索所有资产（通用搜索）
result = search_ips_by_criteria("显示所有资产")
print(result["summary"])
```

### 方法2: 通过 Agent 对话

```python
from test_agents.agent import root_agent

# 启动对话
response = root_agent.query("资产中有安全问题的有哪些？")
print(response)

# 搜索并扫描工作流
response = root_agent.query("查找最近7天没扫描的IP，并对它们进行漏洞扫描")
print(response)
```

### 方法3: 运行演示脚本

```bash
python demo_search.py
```

这会运行所有功能的演示示例。

## 工作流示例

### 完整的"搜索 → 扫描 → 整合"流程

```python
from test_agents.search_agent import search_high_priority_ips
from test_agents.tools import scan_with_dddd

# 步骤1: 搜索高优先级IP
search_result = search_high_priority_ips()
print("【搜索结果】")
print(search_result["summary"])

# 步骤2: 对找到的IP进行扫描
if search_result["data"]:
    for task in search_result["data"]:
        ip = task["ip"]
        print(f"\n扫描 {ip}...")
        scan_result = scan_with_dddd(target=ip)
        
        # 步骤3: 整合结果
        print(f"IP: {ip}")
        print(f"原安全描述: {task['security_description']}")
        print(f"扫描状态: {scan_result['status']}")
```

### 使用 Agent 自动化整个流程

当你通过 `root_agent` 发起请求时，它会自动协调 `search_agent` 和 `detect_agent`：

```python
from test_agents.agent import root_agent

# Agent会自动完成: 搜索 → 扫描 → 整合回复
response = root_agent.query(
    "帮我找出存在安全问题的IP，并用dddd工具扫描它们，最后给我一个综合报告"
)
```

## 返回值格式

所有搜索函数返回统一格式的字典：

```python
{
    "status": "success" | "error",
    "data": [
        {
            "task_id": "task_001",
            "ip": "192.168.1.100",
            "port": "80,443,22",
            "domain": "web.example.com",
            "last_scan_time": "2024-01-10T14:30:00Z",
            "security_description": "暂无安全事件",
            # search_not_scanned_recently 会额外添加:
            "days_since_last_scan": 5
        },
        # ... 更多结果
    ],
    "summary": "找到 3 个存在安全问题的IP地址：\n...",
    "count": 3,
    "error_message": "错误信息（如果有）"
}
```

## test.json 数据格式

```json
{
  "scanning_tasks": [
    {
      "task_id": "task_001",
      "ip": "192.168.1.100",
      "port": "80,443,22",
      "domain": "web.example.com",
      "last_scan_time": "2024-01-10T14:30:00Z",
      "security_description": "暂无安全事件"
    }
  ]
}
```

## Agent 架构

```
root_agent (协调器)
├── search_agent (搜索专家)
│   ├── search_high_priority_ips()
│   ├── search_not_scanned_recently()
│   └── search_ips_by_criteria()
│
└── detect_agent (扫描专家)
    └── scan_with_dddd()
```

## 常见使用场景

1. **安全巡检**: 定期查找长时间未扫描的IP并进行检查
2. **应急响应**: 快速定位存在安全问题的资产
3. **资产管理**: 按端口、域名等条件筛选资产
4. **自动化扫描**: 搜索符合条件的IP后自动触发扫描

## 注意事项

1. 确保 `test.json` 文件路径正确
2. 日期格式应为 ISO 8601 格式（如 "2024-01-10T14:30:00Z"）
3. 安全描述字段用于判断是否存在安全问题，关键词包括："风险"、"威胁"、"漏洞"等
4. 使用 `scan_with_dddd` 需要确保 dddd 二进制文件存在且有执行权限

## 扩展建议

可以根据需要添加更多搜索条件：
- 按风险等级筛选
- 按操作系统类型筛选
- 按资产标签筛选
- 组合多个条件进行复杂查询
