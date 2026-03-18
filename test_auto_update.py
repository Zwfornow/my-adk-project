"""
测试自动更新资产数据库功能
"""

from test_agents.tools import scan_with_dddd, update_asset_after_scan
import json

print("="*70)
print("测试扫描后自动更新 test.json")
print("="*70)

# 读取当前 test.json 的内容
print("\n[步骤1] 读取当前资产数据")
print("-"*70)

with open("test.json", 'r', encoding='utf-8') as f:
    data = json.load(f)

print(f"找到 {len(data['scanning_tasks'])} 个资产")
for task in data['scanning_tasks']:
    print(f"  - {task['ip']} ({task['domain']})")
    print(f"    上次扫描: {task['last_scan_time']}")
    print(f"    安全状态: {task['security_description']}")

# 选择第一个IP进行测试
if data['scanning_tasks']:
    test_ip = data['scanning_tasks'][0]['ip']
    print(f"\n将测试扫描 IP: {test_ip}")
    
    print("\n[步骤2] 执行扫描（快速模式）")
    print("-"*70)
    
    result = scan_with_dddd(
        target=test_ip,
        quick_scan=True,
        disable_poc=True,
        update_asset_db=True,  # 启用自动更新
        timeout=180
    )
    
    print(f"扫描状态: {result['status']}")
    print(f"返回码: {result.get('returncode', 'N/A')}")
    
    if result.get('asset_update'):
        update_info = result['asset_update']
        print(f"\n资产更新状态: {update_info['status']}")
        print(f"更新消息: {update_info['message']}")
        
        if update_info.get('updated'):
            print("\n已更新的字段:")
            for field, value in update_info.get('updated_fields', {}).items():
                print(f"  - {field}: {value}")
    
    print("\n[步骤3] 验证更新结果")
    print("-"*70)
    
    # 重新读取 test.json
    with open("test.json", 'r', encoding='utf-8') as f:
        updated_data = json.load(f)
    
    # 找到对应的资产
    for task in updated_data['scanning_tasks']:
        if task['ip'] == test_ip:
            print(f"\nIP: {task['ip']}")
            print(f"上次扫描: {task['last_scan_time']}")
            print(f"安全状态: {task['security_description']}")
            print(f"开放端口: {task.get('port', 'N/A')}")
            break
    
    print("\n" + "="*70)
    print("测试完成！")
    print("="*70)
else:
    print("\n⚠️  test.json 中没有资产数据，无法测试")
