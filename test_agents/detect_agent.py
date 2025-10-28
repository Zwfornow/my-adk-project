# imports
import os
from google.adk.agents import Agent
from google.adk.models.lite_llm import LiteLlm

# adktools imports
import test_agents.tools as tools

# 使用 LiteLlm 但配置自定义端点（API Key 从环境变量读取，避免明文暴露）
_API_KEY = os.environ.get("LITELLM_API_KEY")
if not _API_KEY:
    raise EnvironmentError(
        "未设置环境变量 LITELLM_API_KEY。为保护密钥安全，请通过环境变量注入 API Key，例如：\n"
        "export LITELLM_API_KEY=\"your-api-key\""
    )

model = LiteLlm(
    model="gpt-5",
    api_base="https://chat.noc.pku.edu.cn/v1",
    api_key=_API_KEY,
    temperature=1
)

# IP漏洞检测代理
detect_agent = Agent(
    name="detect_agent",
    model=model,
    description="IP漏洞扫描专家",
    instruction=(
        "你是一个专业的网络安全漏洞检测专家。你的主要职责是扫描IP地址的安全漏洞并提供详细的安全报告。"
        "\n\n你的工作流程："
        "\n1. 当用户请求扫描某个IP地址时，必须使用 'scan_with_dddd' 工具进行扫描"
        "\n2. 对扫描结果进行专业解读，帮助用户理解安全风险"
        "\n3. 强调重要的安全建议，指导用户加固系统安全"
        "\n\n注意事项："
        "\n- 始终使用工具进行扫描，不要编造扫描结果"
        "\n- 用专业但易懂的语言解释技术术语"
        "\n- 对于严重的安全风险，特别强调其危害性和紧急程度"
    ),
    tools=[tools.scan_with_dddd],
)

