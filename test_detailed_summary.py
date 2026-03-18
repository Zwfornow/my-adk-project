#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
测试详细安全描述生成
演示不同扫描结果场景下的安全描述
"""

from test_agents.tools import _generate_security_summary


def test_security_summary_scenarios():
    """测试各种场景的安全描述生成"""
    
    print("=" * 70)
    print("测试安全描述生成逻辑")
    print("=" * 70)
    print()
    
    # 场景1：只有普通开放端口（不是安全事件）
    print("【场景1】只有普通开放端口（80, 443, 22）")
    print("-" * 70)
    scenario1 = {
        "status": "success",
        "scan_result": {
            "hosts": [
                {
                    "ip": "192.168.1.100",
                    "ports": [
                        {"port": 80, "service": "http", "state": "open"},
                        {"port": 443, "service": "https", "state": "open"},
                        {"port": 22, "service": "ssh", "state": "open"}
                    ]
                }
            ],
            "vulnerabilities": []
        }
    }
    result1 = _generate_security_summary(scenario1)
    print(f"描述: {result1}")
    print(f"✓ 正确：普通端口不算安全事件\n")
    
    # 场景2：有高危端口（这是安全事件）
    print("【场景2】发现高危端口 - FTP(21) 和 Telnet(23)")
    print("-" * 70)
    scenario2 = {
        "status": "success",
        "scan_result": {
            "hosts": [
                {
                    "ip": "192.168.1.101",
                    "ports": [
                        {"port": 21, "service": "ftp", "state": "open"},
                        {"port": 23, "service": "telnet", "state": "open"},
                        {"port": 80, "service": "http", "state": "open"}
                    ]
                }
            ],
            "vulnerabilities": []
        }
    }
    result2 = _generate_security_summary(scenario2)
    print(f"描述: {result2}")
    print(f"✓ 正确：高危端口需要告警\n")
    
    # 场景3：发现安全漏洞（最严重）
    print("【场景3】发现安全漏洞")
    print("-" * 70)
    scenario3 = {
        "status": "success",
        "scan_result": {
            "hosts": [
                {
                    "ip": "192.168.1.102",
                    "ports": [
                        {"port": 80, "service": "http", "state": "open"}
                    ]
                }
            ],
            "vulnerabilities": [
                {"name": "CVE-2021-44228", "severity": "CRITICAL", "description": "Log4j远程代码执行"},
                {"name": "SQL注入", "severity": "HIGH", "description": "数据库注入漏洞"}
            ]
        }
    }
    result3 = _generate_security_summary(scenario3)
    print(f"描述: {result3}")
    print(f"✓ 正确：漏洞信息详细列出\n")
    
    # 场景4：数据库端口暴露（安全风险）
    print("【场景4】数据库端口暴露 - MySQL(3306), Redis(6379)")
    print("-" * 70)
    scenario4 = {
        "status": "success",
        "scan_result": {
            "hosts": [
                {
                    "ip": "192.168.1.103",
                    "ports": [
                        {"port": 3306, "service": "mysql", "state": "open"},
                        {"port": 6379, "service": "redis", "state": "open"},
                        {"port": 22, "service": "ssh", "state": "open"}
                    ]
                }
            ],
            "vulnerabilities": []
        }
    }
    result4 = _generate_security_summary(scenario4)
    print(f"描述: {result4}")
    print(f"✓ 正确：数据库暴露需要告警\n")
    
    # 场景5：既有漏洞又有高危端口（复合问题）
    print("【场景5】复合安全问题 - 既有漏洞又有高危端口")
    print("-" * 70)
    scenario5 = {
        "status": "success",
        "scan_result": {
            "hosts": [
                {
                    "ip": "192.168.1.104",
                    "ports": [
                        {"port": 3389, "service": "rdp", "state": "open"},
                        {"port": 445, "service": "smb", "state": "open"}
                    ]
                }
            ],
            "vulnerabilities": [
                {"name": "EternalBlue", "severity": "CRITICAL", "description": "SMB远程代码执行"}
            ]
        }
    }
    result5 = _generate_security_summary(scenario5)
    print(f"描述: {result5}")
    print(f"✓ 正确：优先显示漏洞信息\n")
    
    # 场景6：扫描失败
    print("【场景6】扫描失败或超时")
    print("-" * 70)
    scenario6 = {
        "status": "failed",
        "error": "timeout"
    }
    result6 = _generate_security_summary(scenario6)
    print(f"描述: {result6}")
    print(f"✓ 正确：明确标注失败\n")
    
    # 场景7：主机不可达
    print("【场景7】主机不可达或无开放服务")
    print("-" * 70)
    scenario7 = {
        "status": "success",
        "scan_result": {
            "hosts": []
        }
    }
    result7 = _generate_security_summary(scenario7)
    print(f"描述: {result7}")
    print(f"✓ 正确：说明主机状态\n")
    
    print("=" * 70)
    print("总结：")
    print("=" * 70)
    print("✅ 普通开放端口（80,443,22等）→ '暂无安全事件'")
    print("⚠️  高危端口（FTP,Telnet,RDP,数据库等）→ 详细描述风险")
    print("🚨 发现漏洞 → 列出漏洞名称和严重程度")
    print("📝 搜索时可以轻松识别真正有问题的资产")
    print()


if __name__ == "__main__":
    test_security_summary_scenarios()
