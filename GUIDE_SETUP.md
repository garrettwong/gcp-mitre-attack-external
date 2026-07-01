# 🛠️ GCP Environment Setup Guide

To fully utilize this framework with real Google Cloud resources, you need to configure two projects and an organization.

## 1. Project Creation
We recommend creating two separate projects to demonstrate the difference between default and hardened configurations.

*   **`mitre-vulnerable`**: A project with default settings, default service accounts, and no organization policies.
*   **`mitre-hardened`**: A project where you will apply the organization policies and IAM restrictions provided in this repo.

```bash
# Create projects
gcloud projects create mitre-vulnerable-$(date +%s)
gcloud projects create mitre-hardened-$(date +%s)
```

## 2. API Enablement
Both projects require the following APIs to be enabled:
*   Compute Engine API (`compute.googleapis.com`)
*   Cloud IAM API (`iam.googleapis.com`)
*   Cloud Logging API (`logging.googleapis.com`)
*   Security Command Center API (`securitycenter.googleapis.com`)

```bash
# Example for one project
gcloud services enable compute.googleapis.com iam.googleapis.com logging.googleapis.com --project=PROJECT_ID
```

## 3. Organization Policies
The `scripts/1b._secure.sh` and `scripts/4b._secure.sh` scripts will attempt to set organization policies. These require **Organization Policy Administrator** permissions at the Organization or Folder level.

Key policies included in this repo:
*   `iam.disableServiceAccountKeyCreation`: Prevents users from creating SA keys.
*   `compute.requireOsLogin`: Enforces OS Login for SSH access.
*   `iam.automaticIamGrantsForDefaultServiceAccounts`: Disables the automatic granting of the Editor role to default service accounts.

## 4. Local Configuration
Create a `config.env` file in the root of the repository to store your project IDs:

```bash
export PROJECT_DEFAULT="mitre-vulnerable-123"
export PROJECT_SECURE="mitre-hardened-456"
export ORG_ID="123456789012"
```

## 5. Permissions Requirements
The account running the scripts needs the following roles:
*   `roles/owner` (on both projects)
*   `roles/orgpolicy.policyAdmin` (at the Org level, if applying policies)
*   `roles/securitycenter.admin` (for SCC findings)
