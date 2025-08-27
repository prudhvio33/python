#!/usr/bin/env python3
"""
AWS IAM Access Key rotation and lifecycle management.

Features:
- List access keys for an IAM user
- Create, activate, deactivate, and delete access keys
- Rotate access keys safely with guardrails

Auth: Uses default AWS credential resolution (env vars, shared config, IAM role)

Example usage:
  python aws_key_rotation.py list --user alice
  python aws_key_rotation.py create --user alice
  python aws_key_rotation.py activate --user alice --key-id AKIA...
  python aws_key_rotation.py deactivate --user alice --key-id AKIA...
  python aws_key_rotation.py delete --user alice --key-id AKIA...
  python aws_key_rotation.py rotate --user alice --deactivate-older --make-room delete_inactive_first

Note:
- Newly created access keys will print the SecretAccessKey once. Store it securely.
- This tool only manages IAM user access keys (not KMS keys).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import time
from dataclasses import dataclass
from typing import List, Optional, Tuple

import importlib

ISO8601 = "%Y-%m-%dT%H:%M:%SZ"


@dataclass
class AccessKey:
    access_key_id: str
    status: str  # 'Active' or 'Inactive'
    create_date: dt.datetime

    @staticmethod
    def from_boto(item: dict) -> "AccessKey":
        return AccessKey(
            access_key_id=item["AccessKeyId"],
            status=item["Status"],
            create_date=item["CreateDate"],
        )


class IAMAccessKeyManager:
    def __init__(self, iam_client=None):
        self.iam = iam_client or importlib.import_module("boto3").client("iam")

    # -------- Listing --------
    def list_access_keys(self, user_name: str) -> List[AccessKey]:
        keys: List[AccessKey] = []
        paginator = self.iam.get_paginator("list_access_keys")
        for page in paginator.paginate(UserName=user_name):
            for meta in page.get("AccessKeyMetadata", []):
                keys.append(AccessKey.from_boto(meta))
        keys.sort(key=lambda k: k.create_date)  # oldest first
        return keys

    # -------- Create --------
    def create_access_key(self, user_name: str) -> Tuple[str, str]:
        """Create a new access key. Returns (AccessKeyId, SecretAccessKey).
        Raises if user already has 2 keys.
        """
        try:
            resp = self.iam.create_access_key(UserName=user_name)
            ak = resp["AccessKey"]["AccessKeyId"]
            sk = resp["AccessKey"]["SecretAccessKey"]
            return ak, sk
        except Exception as e:
            if getattr(e, "response", {}).get("Error", {}).get("Code") == "LimitExceeded":
                raise RuntimeError(
                    f"User {user_name} already has 2 access keys. Delete or deactivate one before creating a new key."
                ) from e
            raise

    # -------- Status updates --------
    def deactivate_access_key(self, user_name: str, access_key_id: str) -> None:
        self.iam.update_access_key(UserName=user_name, AccessKeyId=access_key_id, Status="Inactive")

    def activate_access_key(self, user_name: str, access_key_id: str) -> None:
        self.iam.update_access_key(UserName=user_name, AccessKeyId=access_key_id, Status="Active")

    # -------- Delete --------
    def delete_access_key(self, user_name: str, access_key_id: str) -> None:
        self.iam.delete_access_key(UserName=user_name, AccessKeyId=access_key_id)

    # -------- Helpers --------
    def _get_oldest_key(self, keys: List[AccessKey]) -> Optional[AccessKey]:
        return keys[0] if keys else None

    def _get_oldest_active_key(self, keys: List[AccessKey]) -> Optional[AccessKey]:
        active = [k for k in keys if k.status == "Active"]
        return active[0] if active else None

    def _get_oldest_inactive_key(self, keys: List[AccessKey]) -> Optional[AccessKey]:
        inactive = [k for k in keys if k.status == "Inactive"]
        return inactive[0] if inactive else None

    # -------- Rotation --------
    def rotate_access_key(
        self,
        user_name: str,
        make_room_strategy: str = "delete_inactive_first",
        deactivate_older_active: bool = True,
        sleep_after_create_seconds: int = 10,
    ) -> Tuple[str, str, Optional[str]]:
        """Rotate IAM user access key.

        Returns (new_access_key_id, new_secret_access_key, deactivated_key_id_if_any)

        make_room_strategy:
            - 'delete_inactive_first' (default): delete an inactive key if exists
            - 'delete_oldest_active': delete the oldest active key to make room
            - 'fail': raise if already 2 keys exist

        deactivate_older_active:
            If True, after creating the new key, deactivate the oldest remaining active key
            (safe practice so only the newest key stays Active).
        """
        keys = self.list_access_keys(user_name)

        # Ensure we have capacity for a new key (max 2)
        if len(keys) >= 2:
            if make_room_strategy == "delete_inactive_first":
                oldest_inactive = self._get_oldest_inactive_key(keys)
                if oldest_inactive is not None:
                    self.delete_access_key(user_name, oldest_inactive.access_key_id)
                    keys = self.list_access_keys(user_name)
                else:
                    raise RuntimeError(
                        "No inactive key found to delete. Use make_room_strategy 'delete_oldest_active' or 'fail'."
                    )
            elif make_room_strategy == "delete_oldest_active":
                oldest_active = self._get_oldest_active_key(keys)
                if oldest_active is None:
                    raise RuntimeError("No active key to delete.")
                self.delete_access_key(user_name, oldest_active.access_key_id)
                keys = self.list_access_keys(user_name)
            elif make_room_strategy == "fail":
                raise RuntimeError("User already has 2 keys. Rotation aborted by policy (make_room_strategy=fail).")
            else:
                raise ValueError("Unknown make_room_strategy: " + make_room_strategy)

        # Create the new key
        new_ak, new_sk = self.create_access_key(user_name)

        # IAM is eventually consistent; give a moment before subsequent operations
        if sleep_after_create_seconds > 0:
            time.sleep(sleep_after_create_seconds)

        deactivated_key_id: Optional[str] = None

        if deactivate_older_active:
            keys_after = self.list_access_keys(user_name)
            # Now that a new key is created, deactivate the oldest remaining active key (if any)
            oldest_active = self._get_oldest_active_key(keys_after)
            # If the oldest active is the newly created one, try the next one
            if oldest_active and oldest_active.access_key_id == new_ak:
                # Find the next active (second oldest)
                actives = [k for k in keys_after if k.status == "Active" and k.access_key_id != new_ak]
                oldest_active = actives[0] if actives else None
            if oldest_active is not None:
                self.deactivate_access_key(user_name, oldest_active.access_key_id)
                deactivated_key_id = oldest_active.access_key_id

        return new_ak, new_sk, deactivated_key_id

    # -------- Prune helpers --------
    def delete_keys_older_than(self, user_name: str, older_than_days: int, only_inactive: bool = True) -> List[str]:
        cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=older_than_days)
        keys = self.list_access_keys(user_name)
        deleted: List[str] = []
        for key in keys:
            if key.create_date < cutoff and (not only_inactive or key.status == "Inactive"):
                self.delete_access_key(user_name, key.access_key_id)
                deleted.append(key.access_key_id)
        return deleted


def _print_json(obj) -> None:
    json.dump(obj, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")
    sys.stdout.flush()


def _cmd_list(manager: IAMAccessKeyManager, args: argparse.Namespace) -> None:
    keys = manager.list_access_keys(args.user)
    _print_json([
        {
            "AccessKeyId": k.access_key_id,
            "Status": k.status,
            "CreateDate": k.create_date.strftime(ISO8601),
        }
        for k in keys
    ])


def _cmd_create(manager: IAMAccessKeyManager, args: argparse.Namespace) -> None:
    ak, sk = manager.create_access_key(args.user)
    # Output only once. Store securely.
    _print_json({
        "AccessKeyId": ak,
        "SecretAccessKey": sk,
        "User": args.user,
        "Note": "Store SecretAccessKey securely; it will not be retrievable again.",
    })


def _cmd_activate(manager: IAMAccessKeyManager, args: argparse.Namespace) -> None:
    manager.activate_access_key(args.user, args.key_id)
    _print_json({"Activated": args.key_id, "User": args.user})


def _cmd_deactivate(manager: IAMAccessKeyManager, args: argparse.Namespace) -> None:
    manager.deactivate_access_key(args.user, args.key_id)
    _print_json({"Deactivated": args.key_id, "User": args.user})


def _cmd_delete(manager: IAMAccessKeyManager, args: argparse.Namespace) -> None:
    manager.delete_access_key(args.user, args.key_id)
    _print_json({"Deleted": args.key_id, "User": args.user})


def _cmd_rotate(manager: IAMAccessKeyManager, args: argparse.Namespace) -> None:
    ak, sk, deactivated = manager.rotate_access_key(
        user_name=args.user,
        make_room_strategy=args.make_room,
        deactivate_older_active=args.deactivate_older,
        sleep_after_create_seconds=args.sleep_after_create,
    )
    _print_json({
        "NewAccessKeyId": ak,
        "NewSecretAccessKey": sk,
        "DeactivatedOldKeyId": deactivated,
        "User": args.user,
        "Note": "Store SecretAccessKey securely; it will not be retrievable again.",
    })


def _cmd_prune(manager: IAMAccessKeyManager, args: argparse.Namespace) -> None:
    deleted = manager.delete_keys_older_than(args.user, args.older_than_days, only_inactive=args.only_inactive)
    _print_json({"Deleted": deleted, "User": args.user})


def _build_cli(argv: Optional[List[str]] = None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Manage IAM user access keys (create, activate, deactivate, delete, rotate).")
    sub = parser.add_subparsers(dest="command", required=True)

    # list
    p_list = sub.add_parser("list", help="List IAM user access keys")
    p_list.add_argument("--user", required=True, help="IAM username")
    p_list.set_defaults(func=_cmd_list)

    # create
    p_create = sub.add_parser("create", help="Create a new access key for the user")
    p_create.add_argument("--user", required=True, help="IAM username")
    p_create.set_defaults(func=_cmd_create)

    # activate
    p_activate = sub.add_parser("activate", help="Activate an access key")
    p_activate.add_argument("--user", required=True, help="IAM username")
    p_activate.add_argument("--key-id", required=True, help="AccessKeyId to activate")
    p_activate.set_defaults(func=_cmd_activate)

    # deactivate
    p_deactivate = sub.add_parser("deactivate", help="Deactivate an access key")
    p_deactivate.add_argument("--user", required=True, help="IAM username")
    p_deactivate.add_argument("--key-id", required=True, help="AccessKeyId to deactivate")
    p_deactivate.set_defaults(func=_cmd_deactivate)

    # delete
    p_delete = sub.add_parser("delete", help="Delete an access key")
    p_delete.add_argument("--user", required=True, help="IAM username")
    p_delete.add_argument("--key-id", required=True, help="AccessKeyId to delete")
    p_delete.set_defaults(func=_cmd_delete)

    # rotate
    p_rotate = sub.add_parser("rotate", help="Rotate access keys for a user")
    p_rotate.add_argument("--user", required=True, help="IAM username")
    p_rotate.add_argument("--make-room", choices=["delete_inactive_first", "delete_oldest_active", "fail"], default="delete_inactive_first", help="Strategy if the user already has 2 keys")
    p_rotate.add_argument("--deactivate-older", action="store_true", default=True, help="Deactivate the oldest remaining active key after creating a new one (default)")
    p_rotate.add_argument("--no-deactivate-older", dest="deactivate_older", action="store_false", help="Do not deactivate older active keys")
    p_rotate.add_argument("--sleep-after-create", type=int, default=10, help="Seconds to sleep after key creation to allow IAM eventual consistency")
    p_rotate.set_defaults(func=_cmd_rotate)

    # prune
    p_prune = sub.add_parser("prune", help="Delete keys older than N days (optionally only inactive)")
    p_prune.add_argument("--user", required=True, help="IAM username")
    p_prune.add_argument("--older-than-days", type=int, required=True, help="Delete keys older than this many days")
    p_prune.add_argument("--only-inactive", action="store_true", default=True, help="Only delete inactive keys (default)")
    p_prune.add_argument("--include-active", dest="only_inactive", action="store_false", help="Allow deletion of active keys if older than cutoff")
    p_prune.set_defaults(func=_cmd_prune)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_cli(argv)
    args = parser.parse_args(argv)

    try:
        manager = IAMAccessKeyManager()
        args.func(manager, args)
        return 0
    except Exception as e:
        _print_json({"Error": type(e).__name__, "Message": str(e)})
        return 1


if __name__ == "__main__":
    sys.exit(main())