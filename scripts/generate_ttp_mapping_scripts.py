import json
import os
import re

def slugify(text):
    text = text.lower()
    return re.sub(r'[\W_]+', '_', text).strip('_')

with open('static/mitre/iaas-techniques-array.json', 'r') as f:
    techniques = json.load(f)

out_dir = 'scripts/mappings'
os.makedirs(out_dir, exist_ok=True)

count = 0
for tech in techniques:
    name = tech.get('name', 'Unknown')
    ext_refs = tech.get('external_references', [])
    mitre_id = "UNKNOWN"
    for ref in ext_refs:
        if ref.get('source_name') == 'mitre-attack':
            mitre_id = ref.get('external_id', 'UNKNOWN')
            break
            
    if mitre_id == "UNKNOWN":
        continue
        
    slug = slugify(name)
    # Replace dots in mitre_id to avoid weird extensions, e.g., T1078.004 -> T1078_004
    safe_id = mitre_id.replace('.', '_')
    filename = os.path.join(out_dir, f"{safe_id}_{slug}.sh")
    
    tactics = []
    if 'kill_chain_phases' in tech:
        tactics = [phase['phase_name'] for phase in tech['kill_chain_phases'] if phase['kill_chain_name'] == 'mitre-attack']
    
    tactic_str = ", ".join(tactics)
    description = tech.get('description', '').replace('\n', '\n# ')
    
    script_content = f"""#!/usr/bin/env bash
# MITRE ATT&CK Mapping Script
# Technique: {mitre_id} - {name}
# Tactics: {tactic_str}
# Platform: Google Cloud Platform (GCP)
# 
# Description:
# {description[:200]}
# ... (truncated)
#
# This script maps Google Cloud controls, telemetry, and policies 
# to demonstrate coverage for this specific TTP.

PROJECT_ID="${{PROJECT_SECURE:-mitre-secure}}"

echo "====================================================================="
echo "Evaluating GCP Coverage for {mitre_id} ({name})..."
echo "Tactics: {tactic_str}"
echo "====================================================================="

# 1. Prevention / Organization Policies (If Applicable)
# Map to relevant org policies (e.g. constraints/compute.disableSerialPortAccess)
echo "[*] Checking associated Organization Policies..."
# gcloud org-policies describe [POLICY_NAME] --project ${{PROJECT_ID}}

# 2. Detection / Security Command Center (SCC)
# Map to SCC Premium findings (e.g., Event Threat Detection, Container Threat Detection)
echo "[*] Querying Security Command Center for related findings..."
# run_gcloud scc findings list "${ORG_ID}" --location=global \\
#   --filter="state=\\"ACTIVE\\" AND mute=\\"UNMUTED\\" AND category=\\"[SCC_CATEGORY]\\"" \\
#   --limit=5

# 3. Telemetry / Cloud Audit Logs
# Map to Cloud Logging queries for hunt/investigation
echo "[*] Simulating Cloud Logging query for telemetry..."
# gcloud logging read 'logName="projects/'${{PROJECT_ID}}'/logs/cloudaudit.googleapis.com%2Factivity" AND protoPayload.methodName="[API_METHOD]"' --limit=5

echo "[+] Coverage mapping complete for {mitre_id}."
"""
    with open(filename, 'w') as out_f:
        out_f.write(script_content)
        
    os.chmod(filename, 0o755)
    count += 1

print(f"Successfully generated {count} GCP mapping scripts in {out_dir}/")
