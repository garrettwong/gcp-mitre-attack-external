import json
projects = {'Default Project': 0, 'Secure Project': 0}
current_project = 'Default Project'
with open('logs/audit_logs.json', 'r') as f:
    for line in f:
        try:
            data = json.loads(line)
            cmd = data.get('command', '')
            status = data.get('status', '')
            if 'SUCCESS' in status:
                if 'config set project' in cmd:
                    current_project = 'Default Project' if 'default' in cmd else 'Secure Project'
                    projects[current_project] += 1
                else:
                    p_target = current_project
                    if '--project' in cmd:
                        p_target = 'Default Project' if 'default' in cmd else 'Secure Project'
                    projects[p_target] += 1
        except:
            pass
print(projects)
