# imports
import os
from dotenv import load_dotenv
from google.adk.agents import Agent
from google.adk.models.lite_llm import LiteLlm

# adktools imports
import test_agents.tools as tools

# 读取 .env（如存在）
load_dotenv()

# 使用 LiteLlm 但配置自定义端点（API Key 从环境变量读取，避免明文暴露）
# 支持 LITELLM_API_KEY 与 _LITELLM_API_KEY（兼容现有 .env）
_API_KEY = os.environ.get("LITELLM_API_KEY") or os.environ.get("_LITELLM_API_KEY")
if not _API_KEY:
    raise EnvironmentError(
        "未检测到 API Key。请在项目根目录创建 .env 并写入 LITELLM_API_KEY=your-api-key，\n"
        "或在 zsh 中持久化：echo 'export LITELLM_API_KEY=your-api-key' >> ~/.zshrc && source ~/.zshrc"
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
        "\n1. 当用户请求扫描某个IP地址时，使用 'scan_with_dddd' 工具进行扫描"
        "\n2. 默认使用快速扫描模式（quick_scan=True, disable_poc=True），10-30秒完成"
        "\n3. 如果用户明确要求全面扫描或漏洞检测，则设置 quick_scan=False 和 disable_poc=False"
        "\n4. 对扫描结果进行专业解读，帮助用户理解安全风险"
        "\n5. 强调重要的安全建议，指导用户加固系统安全"
        "\n\n扫描模式选择："
        "\n- 快速扫描（默认）: quick_scan=True, disable_poc=True - 仅扫描常用端口和信息收集，10-30秒"
        "\n- 常用端口扫描: ports='80,443,22,3306,3389' - 扫描指定端口，20-40秒"
        "\n- 全面扫描: quick_scan=False, disable_poc=False - 扫描Top1000端口+漏洞检测，2-5分钟"
        "\n\n处理扫描结果："
        "\n- 检查返回的 scan_result 字段，这是主要的扫描数据"
        "\n- 如果 scan_result 为空但 status='success'，说明扫描完成但未发现开放端口或结果"
        "\n- 检查 warning 或 error_message 字段获取额外信息"
        "\n- 查看 stderr 字段了解扫描过程日志"
        "\n- 如果快速扫描无结果，建议用户进行全面扫描以获取更多信息"
        "\n\n当扫描结果为空时的处理："
        "\n1. 说明已完成扫描但未发现开放端口或可报告的结果"
        "\n2. 可能原因：目标防火墙拦截、主机离线、或确实没有开放服务"
        "\n3. 建议进行全面扫描（quick_scan=False, disable_poc=False）以获取更详细信息"
        "\n4. 或者尝试扫描特定端口（如 ports='80,443,22,3389'）"
        "\n\n注意事项："
        "\n- 始终使用工具进行扫描，不要编造扫描结果"
        "\n- 用专业但易懂的语言解释技术术语"
        "\n- 对于严重的安全风险，特别强调其危害性和紧急程度"
        "\n- 如果用户没有特别要求，优先使用快速扫描以节省时间"
        "\n- 如果扫描结果不理想，主动建议优化扫描参数"
    ),
    tools=[tools.scan_with_dddd],
)

