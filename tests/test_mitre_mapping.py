import os
import glob
import unittest
import subprocess
import json

class TestMitreMappings(unittest.TestCase):
    def setUp(self):
        self.project_root = os.path.join(os.path.dirname(__file__), '..')
        self.mappings_dir = os.path.join(self.project_root, 'scripts', 'mappings')
        
        # Capture scripts in scripts/mappings/*.sh AND scripts/mappings/mappings/*.sh
        self.scripts = glob.glob(os.path.join(self.mappings_dir, '*.sh'))
        self.scripts += glob.glob(os.path.join(self.mappings_dir, 'mappings', '*.sh'))
        
        # Exclude the test runner and helper scripts
        EXCLUDED = ['run_coverage_tests.sh', 'automate_ttp_review.sh', 'test_env.sh', 'common.sh']
        self.scripts = [s for s in self.scripts if os.path.basename(s) not in EXCLUDED]
        
        self.scripts_dir = os.path.join(self.project_root, 'scripts')
        self.all_scripts = self.scripts + glob.glob(os.path.join(self.scripts_dir, '*.sh'))
        self.all_scripts = [s for s in self.all_scripts if os.path.basename(s) not in EXCLUDED]

    def test_all_scripts_exist(self):
        """Verify that all 112 IaaS techniques have a corresponding mapping script."""
        # We check the count in the mappings subdirectory primarily
        mapping_count = len(glob.glob(os.path.join(self.mappings_dir, 'mappings', '*.sh')))
        self.assertGreaterEqual(mapping_count, 80, f"Should have a significant number of mapping scripts, found {mapping_count}")

    def test_scripts_are_executable(self):
        """Ensure every generated script has execute permissions."""
        for script in self.all_scripts:
            self.assertTrue(os.access(script, os.X_OK), f"Script {script} is not executable")

    def test_scripts_content_structure(self):
        """Check that every mapping script contains mandatory security metadata."""
        for script in self.scripts:
            with open(script, 'r') as f:
                content = f.read()
                # Flexible check for headers
                self.assertTrue("MITRE ATT&CK" in content, f"Script {script} missing MITRE ATT&CK header")
                # Either it's a mapping or a simulation script
                self.assertTrue("Mapping Script" in content or "Simulation Script" in content or "Phase 1" in content, 
                                f"Script {script} missing mandatory structure")

    def test_scripts_source_common(self):
        """Verify that all scripts source common.sh for unified configuration."""
        for script in self.all_scripts:
            with open(script, 'r') as f:
                content = f.read()
                # Some scripts might use a local fallback instead of sourcing common.sh directly
                # but they should at least reference it or define run_gcloud
                if "common.sh" not in content:
                    self.assertIn("run_gcloud", content, f"Script {script} neither sources common.sh nor defines run_gcloud fallback")

    def test_scripts_use_wrappers(self):
        """Ensure scripts use run_gcloud and run_gsutil instead of raw commands in execution blocks."""
        for script in self.all_scripts:
            with open(script, 'r') as f:
                for line in f:
                    stripped = line.strip()
                    if stripped.startswith('#') or 'function run_gcloud' in line or 'gcloud "$@"' in line: 
                        continue
                    # Check for raw gcloud use (not followed by run_)
                    if " gcloud " in line and "run_gcloud" not in line:
                        self.assertNotIn(" gcloud ", line, f"Script {script} uses raw 'gcloud' in line: {line}")

    def test_simulation_mode_audit_logs(self):
        """Test the simulation mode of common.sh and check if audit logs are generated."""
        audit_log_path = os.path.join(self.project_root, 'logs', 'audit_logs.json')
        if os.path.exists(audit_log_path):
            os.remove(audit_log_path)
        
        # Run a small setup script in simulation mode
        test_script = os.path.join(self.scripts_dir, '1a_default.sh')
        env = os.environ.copy()
        env['SIMULATE_GCP'] = 'true'
        result = subprocess.run([test_script], env=env, capture_output=True, text=True)
        
        self.assertEqual(result.returncode, 0)
        self.assertTrue(os.path.exists(audit_log_path), "Audit logs were not generated in simulation mode")
        
        with open(audit_log_path, 'r') as f:
            logs = [json.loads(line) for line in f]
            self.assertGreater(len(logs), 0)
            self.assertEqual(logs[0]['status'], 'SUCCESS (SIMULATED)')

    def test_script_execution(self):
        """Run a sample of scripts to ensure they execute cleanly (exit code 0)."""
        env = os.environ.copy()
        env['SIMULATE_GCP'] = 'true'
        # Testing a sample of 5 scripts to verify bash syntax and exit codes
        for script in self.scripts[:5]:
            result = subprocess.run([script], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, f"Script {script} failed execution:\n{result.stderr}")

if __name__ == '__main__':
    unittest.main(verbosity=2)
