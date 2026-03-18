# IP 资产管理与漏洞扫描系统

这是一个基于 Google ADK 的智能 IP 资产管理和漏洞扫描系统，支持从资产库中搜索符合条件的 IP，并对其进行自动化安全扫描。

## 主要功能

### 1. IP 资产搜索 (search_agent)
- 🔍 查找存在安全问题的 IP
- 📅 查找长时间未扫描的 IP  
- 🔌 按端口号筛选 IP
- 🌐 按域名关键词筛选 IP
- 💬 支持自然语言查询

### 2. 漏洞扫描 (detect_agent)
- 🛡️ 使用 dddd 工具进行深度扫描
- 📊 生成详细的安全报告
- ⚠️ 识别安全风险并提供修复建议

### 3. 智能协调 (root_agent)
- 🤖 自动协调搜索和扫描任务
- 🔄 实现"搜索 → 扫描 → 整合回复"的完整工作流
- 📝 生成综合报告

## 快速开始

### 1. 配置 API Key（推荐使用 .env 持久化）

推荐在项目根目录创建 `.env` 文件，持久保存密钥：

```
LITELLM_API_KEY=your-api-key
```

项目已内置自动加载 `.env`，无需每次 `export`。

如果你更偏好 shell 全局持久化（zsh）：

```bash
echo 'export LITELLM_API_KEY="your-api-key"' >> ~/.zshrc
source ~/.zshrc
```

仅本次运行临时设置：

```bash
LITELLM_API_KEY="your-api-key" python3 main.py
```

**安全建议**：
- `.env` 已加入 `.gitignore`，请勿提交密钥到仓库
- 如果密钥曾暴露，请立即重置

### 2. 运行演示

```bash
# 查看 search_agent 的各种功能演示
python demo_search.py

# 启动 Web 界面
adk web
```

### 3. 基本使用

#### 直接调用搜索函数

```python
from test_agents.search_agent import (
    search_high_priority_ips,
    search_not_scanned_recently,
    search_ips_by_criteria
)

# 查找存在安全问题的IP
result = search_high_priority_ips()
print(result["summary"])

# 查找7天未扫描的IP
result = search_not_scanned_recently(days=7)
print(result["summary"])

# 自然语言查询
result = search_ips_by_criteria("最近一周没扫描的ip有哪些")
print(result["summary"])
```

#### 通过 Agent 对话

```python
from test_agents.agent import root_agent

# 简单查询
response = root_agent.query("资产中有安全问题的有哪些？")

# 复杂工作流：搜索 + 扫描
response = root_agent.query(
    "帮我找出优先级高或最近一周没扫描的IP，用dddd扫描它们，然后给我综合报告"
)
```

## 使用场景

### 场景1: 安全巡检
```python
# 查找7天未扫描的IP并自动扫描
root_agent.query("查找最近7天没扫描的IP，并对它们进行扫描")
```

### 场景2: 应急响应
```python
# 快速定位存在安全问题的资产
result = search_high_priority_ips()
for task in result["data"]:
    print(f"IP: {task['ip']}, 问题: {task['security_description']}")
```

### 场景3: 资产筛选
```python
# 查找特定端口开放的IP
result = search_ips_by_criteria("端口3306开放的IP")
```

## 使用 dddd 进行扫描

系统集成了外部 `dddd` 扫描工具：

```python
from test_agents.tools import scan_with_dddd

result = scan_with_dddd(
    target="192.168.1.1",
    binary_path="/Users/zw/实习/dddd-detect/dddd_darwin_arm64",
    extra_args="-o result.txt -ot json",  # 可选
    timeout=300  # 可选
)
print(result)
```

当输出为 JSON 时，返回字典中会包含 `parsed` 键，方便后续处理。

## 项目结构

```
my-adk-project/
├── test_agents/
│   ├── agent.py           # 主协调 Agent
│   ├── search_agent.py    # IP 搜索 Agent
│   ├── detect_agent.py    # 漏洞扫描 Agent
│   ├── tools.py           # 扫描工具函数
│   └── models.py          # 数据模型
├── test.json              # IP 资产数据库
├── demo_search.py         # 演示脚本
├── main.py                # 主程序入口
├── README.md              # 本文件
└── SEARCH_AGENT_USAGE.md  # search_agent 详细使用文档
```

## 数据格式

`test.json` 示例：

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
root_agent (智能协调器)
│
├── search_agent (IP 资产搜索专家)
│   ├── search_high_priority_ips()      # 查找高优先级IP
│   ├── search_not_scanned_recently()   # 查找久未扫描IP
│   └── search_ips_by_criteria()        # 通用查询
│
└── detect_agent (漏洞扫描专家)
    └── scan_with_dddd()                # dddd 扫描工具
```

## 高级用法

查看 [SEARCH_AGENT_USAGE.md](SEARCH_AGENT_USAGE.md) 了解更多详细用法和示例。

## 常见问题

**Q: 如何添加新的搜索条件？**  
A: 在 `search_agent.py` 中的 `search_ips_by_criteria` 函数添加新的条件判断逻辑。

**Q: 扫描结果保存在哪里？**  
A: 默认保存在 `result.txt`，可通过 `extra_args="-o 自定义路径"` 修改。

**Q: 如何自定义 dddd 二进制路径？**  
A: 在调用 `scan_with_dddd` 时传入 `binary_path` 参数。

## 贡献

欢迎提交 Issue 和 Pull Request！

## 许可证

MIT License

