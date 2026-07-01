import json
import re
import os

def parse_coverage():
    log_path = 'logs/coverage_tests.log'
    if not os.path.exists(log_path):
        return {
            'total': 0, 'ok': 0, 'errors': 0, 'pending': 0, 
            'success_rate': '0', 'coverage': '0'
        }
    
    stats = {}
    try:
        with open(log_path, 'r') as f:
            content = f.read()
            content = re.sub(r'\x1b\[[0-9;]*m', '', content)
            
            stats['total'] = int(re.search(r'Total TTPs Evaluated\s*:\s*(\d+)', content).group(1))
            stats['ok'] = int(re.search(r'Scripts Executed OK\s*:\s*(\d+)', content).group(1))
            stats['errors'] = int(re.search(r'Execution Errors\s*:\s*(\d+)', content).group(1))
            stats['pending'] = int(re.search(r'Pending Implementation\s*:\s*(\d+)', content).group(1))
            
            success_match = re.search(r'Execution Success Rate\s*:\s*([\d.]+)', content)
            stats['success_rate'] = success_match.group(1) if success_match else "0"
            
            coverage_match = re.search(r'Actual Covered TTPs\s*:\s*([\d.]+)', content)
            stats['coverage'] = coverage_match.group(1) if coverage_match else "0"
    except Exception as e:
        print(f"Error parsing coverage: {e}")
        return None
    return stats

def parse_audit():
    log_path = 'logs/audit_logs.json'
    tools = {}
    projects = {'Default (Vulnerable)': 0, 'Secure (Hardened)': 0}
    
    if not os.path.exists(log_path):
        return tools, projects
        
    current_project = 'Default (Vulnerable)'
    try:
        with open(log_path, 'r') as f:
            for line in f:
                try:
                    data = json.loads(line)
                    tool = data.get('tool', 'unknown')
                    tools[tool] = tools.get(tool, 0) + 1
                    
                    cmd = data.get('command', '')
                    status = data.get('status', '')
                    if 'SUCCESS' in status:
                        if 'config set project' in cmd:
                            current_project = 'Default (Vulnerable)' if 'default' in cmd else 'Secure (Hardened)'
                            projects[current_project] += 1
                        else:
                            p_target = current_project
                            if '--project' in cmd:
                                p_target = 'Default (Vulnerable)' if 'default' in cmd else 'Secure (Hardened)'
                            projects[p_target] += 1
                except:
                    continue
    except Exception as e:
        print(f"Error parsing audit logs: {e}")
    return tools, projects

def generate_svg(coverage, audit_tools, audit_projects):
    BLUE = "#4285F4"
    GREEN = "#34a853"
    YELLOW = "#fbbc05"
    RED = "#ea4335"
    BG = "#ffffff"
    TEXT = "#202124"
    CARD_BG = "#f8f9fa"

    svg = f'''<svg width="800" height="550" viewBox="0 0 800 550" xmlns="http://www.w3.org/2000/svg">
    <rect width="800" height="550" fill="{BG}"/>
    
    <!-- Header -->
    <rect width="800" height="60" fill="{BLUE}"/>
    <text x="20" y="40" font-family="Arial, sans-serif" font-size="24" font-weight="bold" fill="white">GCP MITRE ATT&amp;CK Dashboard</text>
    <text x="780" y="40" font-family="Arial, sans-serif" font-size="14" fill="white" text-anchor="end">Status: Simulated</text>

    <!-- Metrics Cards -->
    <g transform="translate(20, 80)">
        <rect width="240" height="100" fill="{CARD_BG}" rx="8" stroke="#e0e0e0"/>
        <text x="20" y="30" font-family="Arial" font-size="14" fill="#5f6368">TOTAL TTPS</text>
        <text x="20" y="75" font-family="Arial" font-size="42" font-weight="bold" fill="{TEXT}">{coverage['total']}</text>
    </g>

    <g transform="translate(280, 80)">
        <rect width="240" height="100" fill="{CARD_BG}" rx="8" stroke="#e0e0e0"/>
        <text x="20" y="30" font-family="Arial" font-size="14" fill="#5f6368">SUCCESS RATE</text>
        <text x="20" y="75" font-family="Arial" font-size="42" font-weight="bold" fill="{GREEN}">{coverage['success_rate']}%</text>
    </g>

    <g transform="translate(540, 80)">
        <rect width="240" height="100" fill="{CARD_BG}" rx="8" stroke="#e0e0e0"/>
        <text x="20" y="30" font-family="Arial" font-size="14" fill="#5f6368">COVERAGE</text>
        <text x="20" y="75" font-family="Arial" font-size="42" font-weight="bold" fill="{BLUE}">{coverage['coverage']}%</text>
    </g>

    <!-- Project Segmentation -->
    <g transform="translate(20, 210)">
        <text x="0" y="20" font-family="Arial" font-size="18" font-weight="bold" fill="{TEXT}">TTP Executions by GCP Project</text>
        '''
        
    total_proj = sum(audit_projects.values()) or 1
    def_width = (audit_projects['Default (Vulnerable)'] / total_proj) * 760
    sec_width = (audit_projects['Secure (Hardened)'] / total_proj) * 760
    
    svg += f'''
        <!-- Labels -->
        <text x="0" y="55" font-family="Arial" font-size="14" fill="{TEXT}">Default Project</text>
        <text x="{def_width - 10}" y="55" font-family="Arial" font-size="14" font-weight="bold" fill="{RED}" text-anchor="end">{audit_projects['Default (Vulnerable)']} operations</text>

        <text x="760" y="55" font-family="Arial" font-size="14" fill="{TEXT}" text-anchor="end">Secure Project</text>
        <text x="{def_width + 10}" y="55" font-family="Arial" font-size="14" font-weight="bold" fill="{GREEN}" text-anchor="start">{audit_projects['Secure (Hardened)']} operations</text>

        <!-- Stacked Bar -->
        <rect x="0" y="70" width="{def_width}" height="40" fill="{RED}" rx="4" stroke="white" stroke-width="2"/>
        <rect x="{def_width}" y="70" width="{sec_width}" height="40" fill="{GREEN}" rx="4" stroke="white" stroke-width="2"/>
    </g>

    <!-- Activity Log Summary -->
    <g transform="translate(20, 360)">
        <text x="0" y="20" font-family="Arial" font-size="18" font-weight="bold" fill="{TEXT}">Audit Activity by Tool</text>
        '''
    
    y_offset = 45
    sorted_audit = sorted(audit_tools.items(), key=lambda x: x[1], reverse=True)
    max_count = max(audit_tools.values()) if audit_tools else 1
    
    for tool, count in sorted_audit[:4]:
        width = (count / max_count) * 600
        svg += f'''
        <text x="0" y="{y_offset + 15}" font-family="Arial" font-size="14" fill="{TEXT}">{tool}</text>
        <rect x="100" y="{y_offset}" width="{width}" height="20" fill="{YELLOW}" rx="4"/>
        <text x="{100 + width + 10}" y="{y_offset + 15}" font-family="Arial" font-size="14" fill="#5f6368">{count}</text>
        '''
        y_offset += 30

    svg += '''
    </g>
    
    <text x="400" y="530" font-family="Arial" font-size="12" fill="#5f6368" text-anchor="middle">Generated by Gemini CLI Visualizer</text>
</svg>
'''
    
    with open('visual_results.svg', 'w') as f:
        f.write(svg)
    print("Dashboard saved to visual_results.svg")

if __name__ == "__main__":
    cov = parse_coverage()
    audit_tools, audit_projects = parse_audit()
    if cov:
        generate_svg(cov, audit_tools, audit_projects)
    
    summary = {
        "status": "Success",
        "metrics": cov,
        "projects_segmentation": audit_projects,
        "audit_summary": audit_tools,
        "image_file": "visual_results.svg"
    }
    with open('summary.json', 'w') as f:
        json.dump(summary, f, indent=2)
