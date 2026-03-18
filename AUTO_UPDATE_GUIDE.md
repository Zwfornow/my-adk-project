# 自动更新资产数据库功能说明

## 功能概述

扫描完成后，系统会自动更新 `test.json` 中对应 IP 的信息，包括：
- 📅 最后扫描时间 (`last_scan_time`)
- 🔒 安全描述摘要 (`security_description`)
- 🔌 开放端口列表 (`port`) - 如果扫描结果中包含

## 使用方法

### 默认行为（自动更新）

```python
from test_agents.tools import scan_with_dddd

# 默认会自动更新 test.json
result = scan_with_dddd(
    target="192.168.1.100",
    quick_scan=True,
    disable_poc=True
)

# 检查更新结果
if result.get('asset_update'):
    print(result['asset_update']['message'])
```

### 禁用自动更新

```python
# 如果不想自动更新资产数据库
result = scan_with_dddd(
    target="192.168.1.100",
    update_asset_db=False  # 禁用自动更新
)
```

### 手动更新

```python
from test_agents.tools import scan_with_dddd, update_asset_after_scan

# 先扫描（不自动更新）
scan_result = scan_with_dddd(
    target="192.168.1.100",
    update_asset_db=False
)

# 手动更新
update_result = update_asset_after_scan(
    target="192.168.1.100",
    scan_result=scan_result,
    json_file_path="test.json"
)

print(update_result['message'])
```

## 安全描述生成规则

系统会根据扫描结果自动生成简洁的安全描述：

### 无结果或失败
- `"扫描失败或超时"` - 扫描过程出错
- `"扫描完成，未发现开放端口或可报告的安全问题"` - 没有发现任何开放服务
- `"未发现活跃主机或开放服务"` - 主机不可达或无响应

### 有扫描结果
- `"发现 X 个开放端口"` - 检测到开放的服务端口
- `"检测到 X 个安全漏洞"` - 发现已知漏洞
- `"端口XXX(服务名)存在安全风险"` - 发现高危端口（21/23/445/3389等）
- `"扫描完成，未发现明显安全问题"` - 没有发现明显风险

### 组合描述
多个问题会组合显示，最多显示前3个：
- `"发现 5 个开放端口、检测到 2 个安全漏洞、端口23(telnet)存在安全风险"`

## 返回值示例

### 扫描成功并更新

```python
{
    "status": "success",
    "returncode": 0,
    "scan_result": {...},
    "asset_update": {
        "status": "success",
        "message": "已更新 192.168.1.100 的扫描信息",
        "updated": True,
        "updated_fields": {
            "last_scan_time": "2025-10-29T10:30:00Z",
            "security_description": "发现 3 个开放端口"
        }
    },
    "note": "结果已保存至: dddd_report/dddd_scan_xxx.json\n✓ 已更新资产数据库: 已更新 192.168.1.100 的扫描信息"
}
```

### IP 不在资产库中

```python
{
    "status": "success",
    "scan_result": {...},
    "asset_update": {
        "status": "success",
        "message": "在资产库中未找到 10.0.0.1，跳过更新",
        "updated": False
    }
}
```

## 测试

运行测试脚本查看效果：

```bash
python test_auto_update.py
```

这会：
1. 读取当前 `test.json` 的内容
2. 选择第一个 IP 进行扫描
3. 自动更新扫描信息
4. 显示更新前后的对比

## test.json 示例

### 更新前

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

### 更新后

```json
{
  "scanning_tasks": [
    {
      "task_id": "task_001",
      "ip": "192.168.1.100",
      "port": "80,443,22,3306",
      "domain": "web.example.com",
      "last_scan_time": "2025-10-29T10:30:00Z",
      "security_description": "发现 4 个开放端口、端口3306(mysql)存在安全风险"
    }
  ]
}
```

## 注意事项

1. **匹配规则**: 通过 IP 地址或域名匹配资产记录
2. **时间格式**: 使用 ISO 8601 格式（`YYYY-MM-DDTHH:MM:SSZ`）
3. **编码格式**: 文件保存为 UTF-8，支持中文
4. **缩进格式**: 保持 2 空格缩进，便于阅读
5. **备份建议**: 重要数据请定期备份 `test.json`

## 与 search_agent 配合

更新后的数据会立即被 `search_agent` 识别：

```python
from test_agents.agent import root_agent

# 扫描完成后，立即可以查询最新状态
root_agent.query("查找最近1天扫描过的IP")
root_agent.query("显示存在安全问题的资产")
```

## 批量扫描示例

```python
from test_agents.search_agent import search_not_scanned_recently
from test_agents.tools import scan_with_dddd

# 1. 查找7天未扫描的IP
result = search_not_scanned_recently(days=7)

# 2. 批量扫描并自动更新
for task in result["data"]:
    ip = task["ip"]
    print(f"扫描 {ip}...")
    
    scan_result = scan_with_dddd(
        target=ip,
        quick_scan=True,
        disable_poc=True,
        update_asset_db=True  # 自动更新
    )
    
    if scan_result.get('asset_update', {}).get('updated'):
        print(f"✓ {ip} 扫描完成并更新")
```

## 总结

- ✅ 默认自动更新，无需手动操作
- ✅ 智能生成简洁的安全描述
- ✅ 自动提取端口信息
- ✅ 支持批量扫描更新
- ✅ 与搜索功能无缝集成
