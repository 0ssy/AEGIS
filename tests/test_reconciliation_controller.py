import unittest
from datetime import datetime, timedelta, timezone

from control_plane import ReconciliationController as PublicReconciliationController
from control_plane.agent_commands import (
    AcknowledgementStatus, AgentCommandAcknowledgement, AgentCommandInbox, AgentOperation,
)
from control_plane.contracts import Ownership, ResourceRef
from control_plane.reconciliation_controller import ReconciliationController
from control_plane.node_agent import NodeAgent
from control_plane.state import ActualState, DesiredState, ResourceState
from control_plane.state_store import SQLiteStateRepository


NOW=datetime(2026,12,21,14,0,tzinfo=timezone.utc)

class TestReconciliationController(unittest.TestCase):
    def test_controller_is_exported_from_control_plane(self):
        self.assertIs(PublicReconciliationController, ReconciliationController)

    def setUp(self):
        self.repo=SQLiteStateRepository()
        self.inbox=AgentCommandInbox(local_node_id="node-a")
        self.resource=ResourceRef("web","workload","local",Ownership.AEGIS,{"node_id":"node-a"})
        self.controller=ReconciliationController(
            self.repo,authorize=lambda resource,operation,kind:True,
            clock=lambda:NOW,
        )
    def tearDown(self):
        self.inbox.close()
        self.repo.close()
    def desired(self,spec,resource=None):
        return DesiredState((ResourceState(resource or self.resource,spec),),scope="project-a",observed_at=NOW.isoformat())
    def actual(self,spec,resource=None):
        return ActualState((ResourceState(resource or self.resource,spec),),scope="project-a",observed_at=NOW.isoformat())
    def plan(self):
        return self.controller.plan("project-a",controller_id="controller-a",controller_epoch=4)

    def test_running_but_not_ready_workload_waits_without_restart(self):
        spec={
            "generation":1,"runtime":"oci",
            "artifact_id":"sha256:"+"a"*64,
            "readiness_probe":"oci_healthcheck",
        }
        self.repo.replace_desired(self.desired(spec))
        self.repo.record_actual(self.actual({
            **spec,"_aegis_running":True,
            "_aegis_healthcheck_configured":True,
            "_aegis_health_status":"starting",
        }))
        decision=self.plan().decisions[0]
        self.assertEqual(decision.drift_kind,"NOT_READY")
        self.assertEqual(decision.action,"WAIT_READINESS")
        self.assertFalse(decision.authorized)
        self.assertIsNone(decision.command)

    def test_unhealthy_oci_healthcheck_uses_policy_governed_restart(self):
        spec={
            "generation":1,"runtime":"oci",
            "artifact_id":"sha256:"+"a"*64,
            "readiness_probe":"oci_healthcheck",
        }
        self.repo.replace_desired(self.desired(spec))
        self.repo.record_actual(self.actual({
            **spec,"_aegis_running":True,
            "_aegis_healthcheck_configured":True,
            "_aegis_health_status":"unhealthy",
        }))
        decision=self.plan().decisions[0]
        self.assertEqual(decision.drift_kind,"UNHEALTHY")
        self.assertEqual(decision.action,AgentOperation.RESTART_WORKLOAD.value)
        self.assertEqual(decision.command.workload_generation,1)

    def test_unhealthy_workload_creates_policy_governed_restart(self):
        spec={"generation":1,"runtime":"oci","artifact_id":"sha256:"+"a"*64}
        self.repo.replace_desired(self.desired(spec))
        self.repo.record_actual(self.actual({
            **spec,"_aegis_running":False,"_aegis_status":"exited",
        }))
        decision=self.plan().decisions[0]
        self.assertEqual(decision.drift_kind,"UNHEALTHY")
        self.assertEqual(decision.action,AgentOperation.RESTART_WORKLOAD.value)
        self.assertEqual(decision.command.workload_generation,1)
        self.assertEqual(decision.command.payload,{"scope":"project-a"})

    def test_unhealthy_workload_restarts_through_the_node_agent(self):
        spec={"generation":1,"runtime":"oci","artifact_id":"sha256:"+"a"*64}
        self.repo.replace_desired(self.desired(spec))
        self.repo.record_actual(self.actual({
            **spec,"_aegis_running":False,"_aegis_status":"exited",
        }))
        batch=self.plan()
        delivery=self.controller.enqueue(
            batch,inbox_for_node=lambda node:self.inbox,
            current_controller_id="controller-a",current_controller_epoch=4,
        )
        self.assertEqual(delivery[0].status,"DELIVERED")
        class Runtime:
            def __init__(self): self.calls=[]
            def start(self,*args): self.calls.append(("start",*args))
            def stop(self,*args): self.calls.append(("stop",*args))
            def restart(self,*args): self.calls.append(("restart",*args))
            def inspect(self,*args): return {"running":True}
        runtime=Runtime()
        agent=NodeAgent(
            node_id="node-a",inbox=self.inbox,runtime=runtime,
            current_controller=lambda:("controller-a",4),
            desired_generation=lambda workload:1,clock=lambda:NOW,
        )
        result=agent.run_once()
        self.assertEqual(result[0].status.value,"SUCCEEDED")
        self.assertEqual(runtime.calls[0][0],"restart")

    def test_failed_execution_acknowledgement_generates_new_retry_command(self):
        spec={"generation":1,"runtime":"oci","artifact_id":"sha256:"+"a"*64}
        self.repo.replace_desired(self.desired(spec))
        self.repo.record_actual(self.actual({
            **spec,"_aegis_running":False,"_aegis_status":"exited",
        }))
        batch=self.plan()
        original=batch.decisions[0].command
        self.controller.enqueue(
            batch,inbox_for_node=lambda node:self.inbox,
            current_controller_id="controller-a",current_controller_epoch=4,
        )
        acknowledgement=AgentCommandAcknowledgement(
            command_id=original.command_id,node_id="node-a",
            workload_id="web",workload_generation=1,controller_epoch=4,
            status=AcknowledgementStatus.FAILED,
            acknowledged_at=(NOW+timedelta(seconds=1)).isoformat(),
            correlation_id=original.correlation_id,detail="runtime restart failed",
        )
        self.repo.record_agent_acknowledgement(
            acknowledgement,now=NOW+timedelta(seconds=1)
        )
        retried=self.plan().decisions[0].command
        self.assertNotEqual(retried.command_id,original.command_id)
        self.assertEqual(retried.operation,AgentOperation.RESTART_WORKLOAD)

    def test_missing_aegis_workload_creates_start_command(self):
        self.repo.replace_desired(self.desired({
            "generation":1,"runtime":"oci","artifact_id":"sha256:"+"a"*64,
            "config":{"memory_mb":256},
        }))
        batch=self.plan()
        decision=batch.decisions[0]
        self.assertEqual(decision.action,"START_WORKLOAD")
        self.assertTrue(decision.authorized)
        self.assertEqual(decision.command.operation,AgentOperation.START_WORKLOAD)
        self.assertEqual(decision.command.target_node_id,"node-a")
        self.assertEqual(decision.command.payload["scope"],"project-a")

    def test_start_command_carries_and_validates_resource_contract_version(self):
        self.repo.replace_desired(self.desired({
            "generation":1,
            "runtime":"oci",
            "resource_contract_version":"1.0",
            "artifact_id":"sha256:"+"a"*64,
            "config":{"memory_mb":256},
        }))
        decision = self.plan().decisions[0]
        self.assertEqual(
            decision.command.payload["resource_contract_version"], "1.0"
        )

        self.repo.replace_desired(self.desired({
            "generation":1,
            "runtime":"oci",
            "resource_contract_version":"2.0",
            "artifact_id":"sha256:"+"a"*64,
            "config":{"memory_mb":256},
        }))
        blocked = self.plan().decisions[0]
        self.assertEqual(blocked.action, "BLOCKED")
        self.assertIsNone(blocked.command)
        self.assertIn("resource contract version", blocked.reason)

    def test_external_resource_is_never_mutated(self):
        external=ResourceRef("database","workload","external",Ownership.EXTERNAL,{"node_id":"node-a"})
        self.repo.replace_desired(self.desired({"generation":1,"runtime":"oci","artifact_id":"sha256:"+"a"*64},external))
        batch=self.plan()
        self.assertEqual(batch.decisions[0].action,"OBSERVE_ONLY")
        self.assertIsNone(batch.decisions[0].command)

    def test_changed_workload_requires_generation_increment(self):
        self.repo.replace_desired(self.desired({"generation":1,"runtime":"oci","artifact_id":"sha256:"+"b"*64}))
        self.repo.record_actual(self.actual({"generation":1,"runtime":"oci","artifact_id":"sha256:"+"a"*64}))
        decision=self.plan().decisions[0]
        self.assertEqual(decision.action,"BLOCKED")
        self.assertIsNone(decision.command)

    def test_changed_workload_with_new_generation_starts_new_generation(self):
        self.repo.replace_desired(self.desired({"generation":2,"runtime":"oci","artifact_id":"sha256:"+"b"*64}))
        self.repo.record_actual(self.actual({"generation":1,"runtime":"oci","artifact_id":"sha256:"+"a"*64}))
        decision=self.plan().decisions[0]
        self.assertEqual(decision.action,"START_WORKLOAD")
        self.assertEqual(decision.command.workload_generation,2)

    def test_unexpected_aegis_workload_requires_policy_and_stops(self):
        self.repo.record_actual(self.actual({"generation":1}))
        decision=self.plan().decisions[0]
        self.assertEqual(decision.action,"STOP_WORKLOAD")
        self.assertTrue(decision.authorized)
        self.assertEqual(decision.command.payload["scope"],"project-a")

    def test_default_policy_denies_mutation(self):
        self.controller=ReconciliationController(self.repo,clock=lambda:NOW)
        self.repo.replace_desired(self.desired({"generation":1,"runtime":"oci","artifact_id":"sha256:"+"a"*64}))
        decision=self.plan().decisions[0]
        self.assertEqual(decision.action,"BLOCKED_POLICY")
        self.assertIsNone(decision.command)

    def test_enqueue_rechecks_state_revision_and_fence(self):
        self.repo.replace_desired(self.desired({"generation":1,"runtime":"oci","artifact_id":"sha256:"+"a"*64}))
        batch=self.plan()
        self.repo.replace_desired(self.desired({"generation":2,"runtime":"oci","artifact_id":"sha256:"+"b"*64}))
        with self.assertRaisesRegex(RuntimeError,"state revisions changed"):
            self.controller.enqueue(batch,inbox_for_node=lambda node:self.inbox,
                current_controller_id="controller-a",current_controller_epoch=4)

    def test_enqueue_persists_authorized_command(self):
        self.repo.replace_desired(self.desired({"generation":1,"runtime":"oci","artifact_id":"sha256:"+"a"*64}))
        batch=self.plan()
        result=self.controller.enqueue(batch,inbox_for_node=lambda node:self.inbox,
            current_controller_id="controller-a",current_controller_epoch=4)
        self.assertEqual(len(result),1)
        self.assertEqual(result[0].status,"DELIVERED")
        self.assertTrue(result[0].acceptance.accepted)
        self.assertEqual(len(self.inbox.pending()),1)
        self.assertEqual(self.repo.outbox_records("project-a")[0]["status"],"DELIVERED")

    def test_same_plan_command_is_stably_idempotent(self):
        self.repo.replace_desired(self.desired({"generation":1,"runtime":"oci","artifact_id":"sha256:"+"a"*64}))
        first=self.plan()
        second=self.plan()
        self.assertEqual(first.decisions[0].command.command_id,second.decisions[0].command.command_id)
        first_delivery=self.controller.enqueue(first,inbox_for_node=lambda node:self.inbox,
            current_controller_id="controller-a",current_controller_epoch=4)
        retry=self.controller.enqueue(second,inbox_for_node=lambda node:self.inbox,
            current_controller_id="controller-a",current_controller_epoch=4)
        self.assertEqual(first_delivery[0].status,"DELIVERED")
        self.assertEqual(retry,())
        self.assertEqual(len(self.inbox.pending()),1)

if __name__=="__main__": unittest.main()
