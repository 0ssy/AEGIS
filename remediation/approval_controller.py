
import json
import uuid

from pathlib import Path
from datetime import datetime, timezone

from control_plane.authorization import AuthorizationStore, AuthorizationError


PROJECT_ROOT = Path(__file__).resolve().parents[1]

PLAN_FILE = PROJECT_ROOT / "logs" / "remediation_plans.jsonl"
APPROVAL_FILE = PROJECT_ROOT / "logs" / "remediation_approvals.jsonl"


def read_jsonl(path):
    if not path.exists():
        return []

    with path.open("r", encoding="utf-8") as file:
        return [json.loads(line) for line in file if line.strip()]


def record_approval(plan, approver_principal_id, authorization_store, resource_scope):
    """Record an approval for a remediation plan.

    Requires control-plane authorization (remediation.approve on the
    target resource scope) before recording. Rejects self-approval
    (approver == plan generator).
    """
    if not all(
        isinstance(v, str) and v.strip()
        for v in (approver_principal_id, resource_scope)
    ):
        raise ValueError("approver_principal_id and resource_scope are required")

    # Control-plane authorization gate: no remediation approval without
    # authenticated principal identity and project-scoped authorization.
    authorization_store.require(
        approver_principal_id, "remediation.approve", resource_scope
    )

    # Self-approval prohibition: the principal who generated the plan
    # cannot approve it.
    generator_principal = plan.get("generated_by_principal_id")
    if generator_principal and approver_principal_id == generator_principal:
        raise ValueError("Self-approval is prohibited: approver cannot be the plan generator")

    approvals = read_jsonl(APPROVAL_FILE)

    existing = next(
        (
            item for item in approvals
            if item["plan_id"] == plan["plan_id"]
        ),
        None
    )

    if existing:
        raise ValueError("This plan has already been approved.")

    approval = {
        "approval_id": str(uuid.uuid4()),
        "plan_id": plan["plan_id"],
        "incident_id": plan["incident_id"],
        "approved": True,
        "approved_by": approver_principal_id,
        "approved_at": datetime.now(timezone.utc).isoformat(),
    }

    APPROVAL_FILE.parent.mkdir(parents=True, exist_ok=True)

    with APPROVAL_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(approval) + "\n")

    # Record the approval decision in the tamper-evident audit chain.
    authorization_store.record_operation(
        approver_principal_id,
        "remediation.approve",
        f"{resource_scope}/plan/{plan['plan_id']}",
        "ALLOW",
        {
            "plan_id": plan["plan_id"],
            "incident_id": plan["incident_id"],
            "approval_id": approval["approval_id"],
        },
    )

    return approval


def main():
    print("===================================")
    print("       AEGIS APPROVAL CONTROLLER")
    print("===================================")

    plans = read_jsonl(PLAN_FILE)

    if not plans:
        print("No remediation plans found.")
        return

    plan = plans[-1]

    if plan.get("execution_status") != "NOT_EXECUTED":
        print("Plan is not eligible for approval.")
        return

    if not plan.get("approval_required"):
        print("Approval is not required.")
        return

    print(f"\nPlan ID: {plan['plan_id']}")
    print(f"Machine: {plan['machine']}")

    for item in plan["recommendations"]:
        print(f"- {item['action']}: {item['description']}")

    confirmation = input("\nApprove? (yes/no): ").strip().lower()

    if confirmation != "yes":
        print("Approval declined. No changes made.")
        return

    try:
        # CLI mode: use a default authorization store and principal.
        # In production, the principal and authorization store are provided
        # by the calling context (e.g., the control plane API).
        auth_db = Path(__file__).resolve().parents[1] / "logs" / "iam.sqlite"
        auth_store = AuthorizationStore(str(auth_db))
        approver = plan.get("generated_by_principal_id", "CLI_OPERATOR")
        if approver == "CLI_OPERATOR":
            approver = "CLI_OPERATOR"
        resource_scope = f"project/{plan.get('project_id', 'default')}/*"

        approval = record_approval(
            plan,
            approver_principal_id=approver,
            authorization_store=auth_store,
            resource_scope=resource_scope,
        )
        print("\n[APPROVAL RECORDED]")
        print(f"Approval ID: {approval['approval_id']}")

    except (ValueError, AuthorizationError) as error:
        print(f"\n[REJECTED] {error}")


if __name__ == "__main__":
    main()
