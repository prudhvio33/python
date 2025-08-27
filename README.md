### AWS IAM Access Key Rotation CLI

A small Python CLI for creating, activating, deactivating, deleting, and rotating IAM user access keys.

#### Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

#### Usage

Assumes your AWS credentials and default region are configured (env vars, shared config, or role).

- **List keys**
```bash
python aws_key_rotation.py list --user alice
```

- **Create a key** (prints SecretAccessKey once)
```bash
python aws_key_rotation.py create --user alice
```

- **Activate / Deactivate**
```bash
python aws_key_rotation.py activate --user alice --key-id AKIA...
python aws_key_rotation.py deactivate --user alice --key-id AKIA...
```

- **Delete**
```bash
python aws_key_rotation.py delete --user alice --key-id AKIA...
```

- **Rotate** (default: delete an inactive key to make room; deactivate older active key afterward)
```bash
python aws_key_rotation.py rotate --user alice \
  --make-room delete_inactive_first \
  --deactivate-older
```

- **Prune old keys** (e.g., delete inactive keys older than 45 days)
```bash
python aws_key_rotation.py prune --user alice --older-than-days 45 --only-inactive
```

Outputs are JSON for easy automation. Secrets are only printed at creation time—store them securely.
