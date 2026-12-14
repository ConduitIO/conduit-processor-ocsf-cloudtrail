# CloudTrail samples

Every file here is one CloudTrail event copied unchanged (re-indented) from
[invictus-ir/aws_dataset](https://github.com/invictus-ir/aws_dataset) at commit
`4667aa9c26330bc3317ed8bd526f4b83cff13602`. That repository holds the CloudTrail
log files of an attack simulation run with Stratus Red Team in a test account.
Its license is MIT: `LICENSE-invictus-ir-aws_dataset` in this directory,
Copyright (c) 2023 Invictus Incident Response.

| File | Source file | Element | Event |
| --- | --- | --- | --- |
| `console_login.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1225Z_4iD2boYSOwmb6sWd.json` | `Records[10]` | `signin.amazonaws.com` `ConsoleLogin` |
| `check_mfa.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1230Z_AvIajGd5rkz6vTy4.json` | `Records[12]` | `signin.amazonaws.com` `CheckMfa` |
| `assume_role.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1200Z_iLj9fb7yyUG9X4Bf.json` | `Records[6]` | `sts.amazonaws.com` `AssumeRole` |
| `create_user.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1230Z_ZtUNbBkwAu98FPZb.json` | `Records[12]` | `iam.amazonaws.com` `CreateUser` |
| `delete_user.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1230Z_9SJSsrxJ0ChF5VFb.json` | `Records[38]` | `iam.amazonaws.com` `DeleteUser` |
| `create_role.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1200Z_x9kHmzMa7cx6l9wM.json` | `Records[4]` | `iam.amazonaws.com` `CreateRole` |
| `attach_role_policy.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1200Z_iLj9fb7yyUG9X4Bf.json` | `Records[40]` | `iam.amazonaws.com` `AttachRolePolicy` |
| `put_role_policy.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1200Z_iLj9fb7yyUG9X4Bf.json` | `Records[3]` | `iam.amazonaws.com` `PutRolePolicy` |
| `create_access_key.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1230Z_ZtUNbBkwAu98FPZb.json` | `Records[26]` | `iam.amazonaws.com` `CreateAccessKey` |
| `create_login_profile.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1230Z_04rtp9DpvIpSZzMr.json` | `Records[4]` | `iam.amazonaws.com` `CreateLoginProfile` |
| `get_caller_identity.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1200Z_iLj9fb7yyUG9X4Bf.json` | `Records[2]` | `sts.amazonaws.com` `GetCallerIdentity` |
| `list_users.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1145Z_7xgocspSowgK0Gto.json` | `Records[25]` | `iam.amazonaws.com` `ListUsers` |
| `run_instances.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1200Z_x9kHmzMa7cx6l9wM.json` | `Records[43]` | `ec2.amazonaws.com` `RunInstances` |
| `get_bucket_public_access_block_error.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1145Z_7xgocspSowgK0Gto.json` | `Records[4]` | `s3.amazonaws.com` `GetBucketPublicAccessBlock` |
| `shared_snapshot_volume_created.json` | `CloudTrail/218007301253_CloudTrail_us-east-1_20230710T1200Z_iLj9fb7yyUG9X4Bf.json` | `Records[71]` | `ec2.amazonaws.com` `SharedSnapshotVolumeCreated` |
