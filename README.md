## 配置 API Key（避免明文暴露）

`test_agents/detect_agent.py` 现已从环境变量读取 API Key，不再在代码中硬编码。请在运行前设置环境变量：

```bash
# zsh
export LITELLM_API_KEY="your-api-key"
```

如需临时设置仅对某个命令生效：

```bash
LITELLM_API_KEY="your-api-key" python3 main.py
```

建议：
- 不要把 `.env` 文件提交到仓库。项目 `.gitignore` 已默认忽略 `.env` 及相关文件。
- 若你的密钥曾经在仓库中明文出现，请尽快在相应平台“重置/吊销”旧密钥，并替换为新密钥。

## 使用 dddd 进行扫描

代码中新增了 `test_agents.tools.scan_with_dddd`，可调用外部 `dddd` 二进制进行扫描：

```python
from test_agents.tools import scan_with_dddd

result = scan_with_dddd(
	target="192.168.1.1",
	binary_path="/Users/zw/Downloads/dddd_darwin_arm64",
	extra_args="-ot json",  # 可选
	timeout=300              # 可选
)
print(result)
```

当输出为 JSON 时，返回字典中会包含 `parsed` 键，方便后续解析。

