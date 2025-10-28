
from google.adk.agents import Agent
from google.adk.models.lite_llm import LiteLlm

from test_agents.detect_agent import detect_agent

import os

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


root_agent = Agent(
    name="coordinater",
    model=model,
    description="我是一个AI助手，我可以帮助你进行IP漏洞扫描",
    sub_agents=[detect_agent],
)