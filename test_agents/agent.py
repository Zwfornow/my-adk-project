
from google.adk.agents import Agent
from google.adk.models.lite_llm import LiteLlm

from test_agents.detect_agent import detect_agent
from test_agents.search_agent import search_agent

import os
from dotenv import load_dotenv

# 读取 .env（如存在）以支持项目级持久化配置
load_dotenv()

# 使用 LiteLlm 但配置自定义端点（API Key 从环境变量读取，避免明文暴露）
# 支持 LITELLM_API_KEY 与 _LITELLM_API_KEY（兼容现有 .env）
_API_KEY = (
    os.environ.get("LITELLM_API_KEY")
    or os.environ.get("_LITELLM_API_KEY")
)
if not _API_KEY:
    raise EnvironmentError(
        "未检测到 API Key。请通过以下任一方式配置（推荐使用 .env）：\n"
        "1) 在项目根目录创建 .env，加入： LITELLM_API_KEY=your-api-key\n"
        "2) 或在 zsh 中持久化：echo 'export LITELLM_API_KEY=your-api-key' >> ~/.zshrc && source ~/.zshrc\n"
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
    description="我是一个AI助手，我可以帮助你进行IP资产管理和漏洞扫描",
    instruction=(
        "你是一个智能安全助手，负责协调IP资产搜索和漏洞扫描工作。"
        "\n\n你的工作流程："
        "\n1. 当用户询问资产情况（如：哪些IP有安全问题、哪些IP很久没扫描）时，委托 search_agent 进行查找"
        "\n2. 当用户要求扫描IP时，委托 detect_agent 进行扫描"
        "\n3. 当用户要求对搜索结果进行扫描时，先用 search_agent 查找，然后用 detect_agent 扫描找到的IP，最后整合两部分结果进行回复"
        "\n\n注意："
        "\n- 合理利用两个子 agent 的专长"
        "\n- 对于复合任务（搜索+扫描），要确保先搜索、再扫描、最后整合结果"
        "\n- 用清晰的格式展示搜索和扫描结果"
    ),
    sub_agents=[search_agent, detect_agent],
)