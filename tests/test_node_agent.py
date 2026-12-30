import json
import os
import stat
import tempfile
import subprocess
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

from control_plane.agent_commands import (
    AcknowledgementStatus, AgentCommand, AgentCommandInbox, AgentOperation,
)
from control_plane.docker_ingress_relay import DockerIngressRelayProvider
from control_plane.node_agent import DockerCLIAdapter, NodeAgent, NodeAgentService, RuntimeExecutionError