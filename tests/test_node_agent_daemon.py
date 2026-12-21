import json
import os
import tempfile
import unittest
from pathlib import Path

from control_plane.node_agent_daemon import _secret, load_config


class TestNodeAgentDaemonConfig(unittest.TestCase):
    def test_load_config_rejects_missing_sections(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"node.json"
            path.write_text(json.dumps({"node_id":"node-a"}),encoding="utf-8")
            with self.assertRaisesRegex(ValueError,"missing fields"):
                load_config(str(path))

    def test_load_config_accepts_complete_node_configuration(self):
        config={
            "node_id":"node-a",
            "listen":{"host":"0.0.0.0","port":9443},
            "server_tls":{"certificate":"/etc/aegis/node.crt","private_key":"/etc/aegis/node.key","client_ca":"/etc/aegis/controller-ca.crt"},
            "control_plane":{"base_url":"https://control.example:9444","ca_certificate":"/etc/aegis/control-ca.crt","client_certificate":"/etc/aegis/node-client.crt","client_private_key":"/etc/aegis/node-client.key"},
            "controller_credential":{"controller_id":"controller-a","key_id":"controller-v1","secret_env":"AEGIS_CONTROLLER_SECRET"},
            "node_credential":{"key_id":"node-v1","secret_env":"AEGIS_NODE_SECRET"},
            "storage":{"inbox_db":"/var/lib/aegis/inbox.db","controller_fence_db":"/var/lib/aegis/fence.db","replay_db":"/var/lib/aegis/replay.db","sequence_db":"/var/lib/aegis/sequence.db"},
        }
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"node.json"
            path.write_text(json.dumps(config),encoding="utf-8")
            loaded=load_config(str(path))
            self.assertEqual(loaded["node_id"],"node-a")
            self.assertEqual(loaded["listen"]["port"],9443)

    def test_secret_is_loaded_from_environment_and_minimum_length_is_enforced(self):
        name="AEGIS_TEST_DAEMON_SECRET"
        previous=os.environ.get(name)
        try:
            os.environ[name]="s"*32
            self.assertEqual(_secret(name),b"s"*32)
            os.environ[name]="short"
            with self.assertRaisesRegex(ValueError,"32 bytes"):
                _secret(name)
            os.environ.pop(name,None)
            with self.assertRaises(RuntimeError):
                _secret(name)
        finally:
            if previous is None:
                os.environ.pop(name,None)
            else:
                os.environ[name]=previous


if __name__=="__main__":
    unittest.main()
