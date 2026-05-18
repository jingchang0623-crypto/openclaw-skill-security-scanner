#!/usr/bin/env python3
"""
OpenClaw Skill Security Scanner
🔐 基于 Snyk Agent Scan 方法论的 OpenClaw Skill 安全扫描器

功能：
1. 检测 Skill 中的敏感信息（API Keys、密码、Token）
2. 检查危险命令执行模式
3. 验证 SKILL.md 结构完整性
4. 扫描依赖项漏洞（references 中的外部链接）
5. 生成安全评分报告

灵感来源：
- tech-leads-club/agent-skills (GitHub Trending #1 today, 1,244⭐)
- Snyk Agent Scan (formerly mcp-scan)
- 12-factor-agents Factor 4: Tools are just structured outputs

Author: miaoquai.com
License: MIT
"""

import re
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Tuple
from datetime import datetime

class SkillSecurityScanner:
    """OpenClaw Skill 安全扫描器"""
    
    # 敏感信息正则模式
    SENSITIVE_PATTERNS = {
        'api_key': [
            r'(?i)api[_-]?key["\']?\s*[:=]\s*["\']?[a-zA-Z0-9]{20,}["\']?',
            r'sk-[a-zA-Z0-9]{32,}',  # OpenAI-style
            r'Bearer\s+[a-zA-Z0-9_\-\.]{20,}',
        ],
        'aws_credentials': [
            r'AKIA[0-9A-Z]{16}',  # AWS Access Key
            r'(?i)aws[_-]?secret[_-]?access[_-]?key["\']?\s*[:=]\s*["\']?[a-zA-Z0-9/+=]{40}["\']?',
        ],
        'github_token': [
            r'ghp_[a-zA-Z0-9]{36}',  # GitHub Personal Access Token
            r'github_pat_[a-zA-Z0-9_]{82}',  # Fine-grained PAT
        ],
        'private_key': [
            r'-----BEGIN [A-Z]+ PRIVATE KEY-----',
            r'-----BEGIN RSA PRIVATE KEY-----',
        ],
        'generic_secret': [
            r'(?i)password["\']?\s*[:=]\s*["\']?[^\s"\']{8,}["\']?',
            r'(?i)secret["\']?\s*[:=]\s*["\']?[a-zA-Z0-9]{16,}["\']?',
        ]
    }
    
    # 危险命令模式
    DANGEROUS_COMMANDS = [
        r'rm\s+-rf\s+/(?!\S)',  # rm -rf /
        r'rm\s+-rf\s+\*',  # rm -rf *
        r'dd\s+if=.*of=/dev/',  # dd 写设备
        r'chmod\s+777',  # chmod 777
        r'curl\s+.*\|\s*(?:ba)?sh',  # curl | sh
        r'wget\s+.*-O\s*-\s*\|\s*(?:ba)?sh',  # wget | sh
        r'>?\s*/dev/sd[a-z]',  # 写磁盘
        r'mkfs\.',  # 格式化
    ]
    
    def __init__(self, skill_path: str):
        self.skill_path = Path(skill_path)
        self.issues = []
        self.score = 100  # 初始满分
        
    def scan(self) -> Dict:
        """执行完整扫描"""
        print(f"🔍 Scanning: {self.skill_path}")
        
        if not self.skill_path.exists():
            return {'error': f'Path not found: {self.skill_path}'}
        
        # 1. 扫描 SKILL.md
        skill_md = self.skill_path / 'SKILL.md'
        if skill_md.exists():
            self._scan_file(skill_md, 'SKILL.md')
        else:
            self._add_issue('critical', 'missing_skill_md', 'SKILL.md not found')
        
        # 2. 扫描 templates 目录
        templates_dir = self.skill_path / 'templates'
        if templates_dir.exists():
            self._scan_directory(templates_dir)
        
        # 3. 扫描 references 目录
        references_dir = self.skill_path / 'references'
        if references_dir.exists():
            self._scan_directory(references_dir)
        
        # 4. 检查危险命令执行模式
        self._check_dangerous_patterns()
        
        # 5. 验证结构完整性
        self._validate_structure()
        
        return self._generate_report()
    
    def _scan_file(self, file_path: Path, relative_path: str):
        """扫描单个文件"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # 检测敏感信息
            for category, patterns in self.SENSITIVE_PATTERNS.items():
                for pattern in patterns:
                    matches = re.finditer(pattern, content)
                    for match in matches:
                        self._add_issue(
                            'critical',
                            f'sensitive_{category}',
                            f'Found potential {category} in {relative_path}',
                            match.group(),
                            self._get_line_number(content, match.start())
                        )
            
            # 扫描文件中的 URL（references 可能有恶意链接）
            urls = re.findall(r'https?://[^\s<>"\']+', content)
            for url in urls:
                if self._is_suspicious_url(url):
                    self._add_issue(
                        'medium',
                        'suspicious_url',
                        f'Suspicious URL in {relative_path}: {url}'
                    )
                    
        except Exception as e:
            self._add_issue('low', 'file_read_error', f'Error reading {relative_path}: {str(e)}')
    
    def _scan_directory(self, directory: Path):
        """递归扫描目录"""
        for file_path in directory.rglob('*'):
            if file_path.is_file():
                rel_path = file_path.relative_to(self.skill_path)
                self._scan_file(file_path, str(rel_path))
    
    def _check_dangerous_patterns(self):
        """检查危险命令模式"""
        skill_md = self.skill_path / 'SKILL.md'
        if not skill_md.exists():
            return
        
        try:
            with open(skill_md, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            for pattern in self.DANGEROUS_COMMANDS:
                if re.search(pattern, content, re.IGNORECASE):
                    self._add_issue(
                        'high',
                        'dangerous_command',
                        f'Dangerous command pattern detected: {pattern}'
                    )
        except:
            pass
    
    def _validate_structure(self):
        """验证 Skill 结构完整性"""
        required_files = ['SKILL.md']
        recommended_files = ['templates/', 'references/']
        
        for req in required_files:
            if not (self.skill_path / req).exists():
                self._add_issue('critical', 'missing_required', f'Missing required: {req}')
        
        # 检查 SKILL.md 是否包含必要章节
        skill_md = self.skill_path / 'SKILL.md'
        if skill_md.exists():
            with open(skill_md, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read().lower()
            
            required_sections = ['description', 'usage', 'example']
            for section in required_sections:
                if section not in content:
                    self._add_issue(
                        'medium',
                        'missing_section',
                        f'SKILL.md missing recommended section: {section}'
                    )
    
    def _is_suspicious_url(self, url: str) -> bool:
        """检查 URL 是否可疑"""
        suspicious_patterns = [
            r'bit\.ly',
            r'tinyurl\.com',
            r'\.exe$',
            r'\.sh$',
            r'curl.*\|.*sh',
        ]
        return any(re.search(p, url, re.IGNORECASE) for p in suspicious_patterns)
    
    def _get_line_number(self, content: str, char_index: int) -> int:
        """获取字符索引对应的行号"""
        return content[:char_index].count('\n') + 1
    
    def _add_issue(self, severity: str, issue_type: str, message: str, 
                   evidence: str = None, line: int = None):
        """记录问题"""
        severity_scores = {'critical': 30, 'high': 20, 'medium': 10, 'low': 5}
        self.score -= severity_scores.get(severity, 0)
        
        issue = {
            'severity': severity,
            'type': issue_type,
            'message': message,
            'evidence': evidence,
            'line': line
        }
        self.issues.append(issue)
    
    def _generate_report(self) -> Dict:
        """生成扫描报告"""
        self.score = max(0, self.score)
        
        # 按严重程度分类
        by_severity = {}
        for issue in self.issues:
            sev = issue['severity']
            by_severity.setdefault(sev, []).append(issue)
        
        return {
            'skill_path': str(self.skill_path),
            'scan_time': datetime.now().isoformat(),
            'score': self.score,
            'total_issues': len(self.issues),
            'issues_by_severity': {k: len(v) for k, v in by_severity.items()},
            'issues': self.issues,
            'passed': self.score >= 80,
            'grade': self._get_grade()
        }
    
    def _get_grade(self) -> str:
        """获取安全等级"""
        if self.score >= 90: return 'A (Excellent)'
        elif self.score >= 80: return 'B (Good)'
        elif self.score >= 60: return 'C (Fair)'
        elif self.score >= 40: return 'D (Poor)'
        else: return 'F (Critical)'

def main():
    """主函数"""
    if len(sys.argv) < 2:
        print("Usage: python openclaw-skill-security-scanner.py <skill_path>")
        print("\nExample:")
        print("  python openclaw-skill-security-scanner.py ~/.openclaw/skills/my-skill")
        print("  python openclaw-skill-security-scanner.py ./my-skill/")
        sys.exit(1)
    
    skill_path = sys.argv[1]
    scanner = SkillSecurityScanner(skill_path)
    report = scanner.scan()
    
    # 输出报告
    print("\n" + "="*60)
    print("🔐 OpenClaw Skill Security Scan Report")
    print("="*60)
    
    if 'error' in report:
        print(f"❌ Error: {report['error']}")
        sys.exit(1)
    
    print(f"\n📂 Skill: {report['skill_path']}")
    print(f"🕐 Scan Time: {report['scan_time']}")
    print(f"🎯 Security Score: {report['score']}/100")
    print(f"📊 Grade: {report['grade']}")
    print(f"⚠️  Total Issues: {report['total_issues']}")
    
    if report['issues_by_severity']:
        print(f"\n📋 Issues by Severity:")
        for sev, count in report['issues_by_severity'].items():
            icon = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}.get(sev, '⚪')
            print(f"  {icon} {sev.upper()}: {count}")
    
    if report['issues']:
        print(f"\n📝 Detailed Issues:")
        for i, issue in enumerate(report['issues'], 1):
            icon = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🟢'}.get(issue['severity'], '⚪')
            print(f"\n{icon} Issue #{i}: [{issue['severity'].upper()}] {issue['type']}")
            print(f"   Message: {issue['message']}")
            if issue['evidence']:
                print(f"   Evidence: {issue['evidence'][:80]}...")
            if issue['line']:
                print(f"   Line: {issue['line']}")
    
    print("\n" + "="*60)
    if report['passed']:
        print("✅ Security scan PASSED")
    else:
        print("❌ Security scan FAILED - Issues found!")
    print("="*60)
    
    # 输出 JSON 格式报告
    json_report_path = Path(skill_path) / 'security-scan-report.json'
    with open(json_report_path, 'w') as f:
        json.dump(report, f, indent=2)
    print(f"\n📄 Full report saved to: {json_report_path}")
    
    # 返回退出码
    sys.exit(0 if report['passed'] else 1)

if __name__ == '__main__':
    main()
