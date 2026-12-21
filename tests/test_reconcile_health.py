import unittest
from datetime import datetime, timezone

from control_plane.contracts import Ownership, ResourceRef
from control_plane.reconciler import reconcile
from control_plane.state import ActualState, DesiredState, ResourceState

NOW=datetime(2026,12,21,18,30,tzinfo=timezone.utc)

class TestDesiredObservedMatching(unittest.TestCase):
    def setUp(self):
        self.ref=ResourceRef("web","workload","local",Ownership.AEGIS,{"node_id":"node-a"})
    def desired(self,spec):
        return DesiredState((ResourceState(self.ref,spec),),scope="project-a",observed_at=NOW.isoformat())
    def actual(self,spec):
        return ActualState((ResourceState(self.ref,spec),),scope="project-a",observed_at=NOW.isoformat())

    def test_runtime_only_observation_fields_do_not_create_spec_drift(self):
        expected={"generation":1,"runtime":"oci","config":{"cpu_millis":500}}
        observed={
            **expected,"_aegis_running":True,"_aegis_status":"running",
            "runtime_observed_at":"2026-12-21T18:30:00+00:00",
        }
        result=reconcile(self.desired(expected),self.actual(observed))
        self.assertEqual(result[0].kind,"IN_SYNC")

    def test_stopped_workload_is_classified_as_unhealthy(self):
        expected={"generation":1,"runtime":"oci"}
        observed={**expected,"_aegis_running":False,"_aegis_status":"exited"}
        result=reconcile(self.desired(expected),self.actual(observed))
        self.assertEqual(result[0].kind,"UNHEALTHY")

    def test_required_oci_healthcheck_in_starting_state_is_not_ready(self):
        expected={"generation":1,"runtime":"oci","readiness_probe":"oci_healthcheck"}
        observed={
            **expected,"_aegis_running":True,
            "_aegis_healthcheck_configured":True,"_aegis_health_status":"starting",
        }
        result=reconcile(self.desired(expected),self.actual(observed))
        self.assertEqual(result[0].kind,"NOT_READY")

    def test_required_oci_healthcheck_missing_from_image_is_not_ready(self):
        expected={"generation":1,"runtime":"oci","readiness_probe":"oci_healthcheck"}
        observed={
            **expected,"_aegis_running":True,
            "_aegis_healthcheck_configured":False,"_aegis_health_status":None,
        }
        result=reconcile(self.desired(expected),self.actual(observed))
        self.assertEqual(result[0].kind,"NOT_READY")

    def test_required_oci_healthcheck_unhealthy_state_is_unhealthy(self):
        expected={"generation":1,"runtime":"oci","readiness_probe":"oci_healthcheck"}
        observed={
            **expected,"_aegis_running":True,
            "_aegis_healthcheck_configured":True,"_aegis_health_status":"unhealthy",
        }
        result=reconcile(self.desired(expected),self.actual(observed))
        self.assertEqual(result[0].kind,"UNHEALTHY")

    def test_required_oci_healthcheck_healthy_state_is_in_sync(self):
        expected={"generation":1,"runtime":"oci","readiness_probe":"oci_healthcheck"}
        observed={
            **expected,"_aegis_running":True,
            "_aegis_healthcheck_configured":True,"_aegis_health_status":"healthy",
        }
        result=reconcile(self.desired(expected),self.actual(observed))
        self.assertEqual(result[0].kind,"IN_SYNC")

    def test_desired_field_mismatch_still_requires_new_generation(self):
        expected={"generation":2,"runtime":"oci"}
        observed={"generation":1,"runtime":"oci","_aegis_running":True}
        result=reconcile(self.desired(expected),self.actual(observed))
        self.assertEqual(result[0].kind,"CHANGED")

if __name__=="__main__": unittest.main()
