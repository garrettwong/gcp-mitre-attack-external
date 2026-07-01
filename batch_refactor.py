import os
import re

def refactor_file(file_path):
    if file_path.endswith('common.sh') or file_path.endswith('batch_refactor.py'):
        return

    print(f"Refactoring {file_path}...")
    with open(file_path, 'r') as f:
        lines = f.readlines()

    if not lines:
        return

    new_lines = []
    shebang = lines[0]
    if shebang.startswith('#!'):
        new_lines.append(shebang)
        start_idx = 1
    else:
        start_idx = 0

    # Determine relative path to common.sh
    depth = file_path.count('/')
    if file_path == 'cleanup.sh':
        common_path = 'scripts/common.sh'
    elif 'scripts/mappings/mappings/' in file_path:
        common_path = '../../common.sh'
    elif 'scripts/mappings/' in file_path:
        common_path = '../common.sh'
    elif 'scripts/' in file_path:
        common_path = './common.sh'
    else:
        common_path = os.path.relpath('scripts/common.sh', os.path.dirname(file_path))

    source_line = f'source "$(dirname "$0")/{common_path}"\n'
    
    # Check if already sourced
    already_sourced = any('common.sh' in line for line in lines)
    if not already_sourced:
        new_lines.insert(start_idx, source_line)
        new_lines.insert(start_idx + 1, "\n")

    for line in lines[start_idx:]:
        if 'common.sh' in line:
            new_lines.append(line)
            continue
            
        # Replace PROJECT_NUMBER calculation
        line = re.sub(r'PROJECT_NUMBER=\$\(gcloud projects describe \$\{PROJECT_ID\} --format="get\(projectNumber\)"\)', 
                      r'PROJECT_NUMBER=$(get_project_number ${PROJECT_ID})', line)
        
        # Replace gcloud and gsutil with wrappers
        # Use word boundaries to avoid replacing substrings
        line = re.sub(r'\bgcloud\b', 'run_gcloud', line)
        line = re.sub(r'\bgsutil\b', 'run_gsutil', line)
        
        new_lines.append(line)

    with open(file_path, 'w') as f:
        f.writelines(new_lines)

def main():
    scripts = []
    for root, dirs, files in os.walk('scripts'):
        for file in files:
            if file.endswith('.sh'):
                scripts.append(os.path.join(root, file))
    
    scripts.append('cleanup.sh')
    
    for script in scripts:
        refactor_file(script)

if __name__ == "__main__":
    main()
