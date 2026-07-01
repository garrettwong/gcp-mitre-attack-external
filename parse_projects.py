import json

project_counts = {'mitre-default-500915': 0, 'mitre-secure-500915': 0, 'unknown': 0}
current_project = 'unknown'

with open('logs/audit_logs.json', 'r') as f:
    for line in f:
        try:
            data = json.loads(line)
            cmd = data.get('command', '')
            status = data.get('status', '')
            
            if 'SUCCESS' in status:
                if 'config set project' in cmd:
                    current_project = cmd.split('project')[-1].strip()
                elif '--project' in cmd:
                    # simplistic extraction
                    parts = cmd.split('--project')
                    proj = parts[1].strip().split()[0].replace('=', '')
                    project_counts[proj] = project_counts.get(proj, 0) + 1
                    continue
                elif '--project=' in cmd:
                    parts = cmd.split('--project=')
                    proj = parts[1].strip().split()[0]
                    project_counts[proj] = project_counts.get(proj, 0) + 1
                    continue
                
                if current_project in project_counts:
                    project_counts[current_project] += 1
                else:
                    project_counts[current_project] = 1
        except Exception as e:
            pass

print(project_counts)
