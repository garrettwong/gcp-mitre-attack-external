# Setup for real mode

Simulation mode needs none of this. To run the scripts against real Google Cloud resources you need two projects in an organization.

## 1. Project Creation
Use two projects, so the default and hardened configurations can be compared side by side.

*   **`mitre-default`** (`PROJECT_DEFAULT`): default settings, default service accounts, no organization policies.
*   **`mitre-secure`** (`PROJECT_SECURE`): the organization policies and IAM restrictions from this repository applied.

```bash
# Create projects
# Project IDs are global: add a suffix
gcloud projects create mitre-default-$(date +%s)
gcloud projects create mitre-secure-$(date +%s)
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
export PROJECT_DEFAULT="my-mitre-default"
export PROJECT_SECURE="my-mitre-secure"
export ORG_ID="123456789012"
```

## 5. Permissions Requirements
The account running the scripts needs the following roles:
*   `roles/owner` (on both projects)
*   `roles/orgpolicy.policyAdmin` (at the Org level, if applying policies)
*   `roles/securitycenter.admin` (for SCC findings)
