"""The public installation profile: neutral names (coordinator, mac-node, linux-node).

Data only: read and checked by `fleet_marshal.core_profile`. Kept as a Python
module so every installer that ships the `fleet_marshal` package ships it too.
"""

MAC_TRANSPORT_HELPER = "ai-link-node-transport"
MAC_DIRECT_HOST = "mac-node"
MAC_DIRECT_ENDPOINT = "mac-node-direct"
MAC_DIRECT_GATE = "/usr/local/libexec/ai-link/ai-link-node-ssh"

# The fixed-profile transport in a public checkout serves the direct route.
TRANSPORT_PROFILES = {
    "ai-link-pro-transport": {
        "host": MAC_DIRECT_HOST,
        "legacy_endpoint": MAC_DIRECT_ENDPOINT,
        "endpoint": "/usr/local/libexec/ai-link/ai-link-codex-task",
        "allowed_signers": "/etc/ai-link/remote-authority-public/mac-node.allowed_signers",
        "gates": {MAC_DIRECT_ENDPOINT: MAC_DIRECT_GATE},
    },
}
GATE_MASTERS = {}

LINUX_NODE_TRANSPORT = {
    'endpoint': 'linux-node-ssh',
    'agent': 'codex',
    'transport': 'ssh',
    'host': 'linux-node',
    'wrapper': '/usr/local/libexec/ai-link/ai-link-linux-node-ssh',
    'profiles': ['codex-linux'],
    'worker_pin': None,
    'served': True,
    'description': 'Codex on a Linux node; claimable only from an activated codex-linux inventory node',
}

# The runner calls these no-argv admission helpers through sudo.
REMOTE_ENDPOINTS = {
    MAC_DIRECT_ENDPOINT: {'provider': 'codex', 'host': MAC_DIRECT_HOST, 'helper': MAC_TRANSPORT_HELPER},
    LINUX_NODE_TRANSPORT['endpoint']: {
        'provider': LINUX_NODE_TRANSPORT['agent'],
        'host': LINUX_NODE_TRANSPORT['host'],
        'helper': 'ai-link-linux-node-transport',
    },
}

PROFILE = {'schema': 'install-profile/1',
 'name': 'public',
 'roles': {'coordinator': 'coordinator', 'codex_mac': 'mac-node', 'codex_linux': 'linux-node'},
 'provider_homes': {'claude': '/home/marshal-agent', 'grok': '/home/marshal-grok'},
 'session_service': 'session service',
 'evidence_policies': {},
 'marshal_legacy_labels': {},
 'node_profiles': [{'name': 'codex-darwin',
                    'agent': 'codex',
                    'platform': 'darwin',
                    'agent_authority': True,
                    'writes': True,
                    'description': 'macOS, Codex CLI, launchd/process-group contract'},
                   {'name': 'codex-linux',
                    'agent': 'codex',
                    'platform': 'linux',
                    'agent_authority': True,
                    'writes': True,
                    'description': 'Linux, Codex CLI, systemd/cgroup boundary'},
                   {'name': 'claude-linux',
                    'agent': 'claude',
                    'platform': 'linux',
                    'agent_authority': True,
                    'writes': True,
                    'description': 'claude on a Linux node'},
                   {'name': 'antigravity-linux',
                    'agent': 'antigravity',
                    'platform': 'linux',
                    'agent_authority': True,
                    'writes': False,
                    'description': 'antigravity on a Linux node'},
                   {'name': 'claude-coordinator',
                    'agent': 'claude',
                    'platform': 'linux',
                    'agent_authority': True,
                    'writes': True,
                    'description': 'Claude Code on the coordinator with curated project memory'}],
 'transports': [{'endpoint': 'coordinator-local',
                 'agent': 'claude',
                 'transport': 'local',
                 'host': 'coordinator',
                 'wrapper': '/usr/local/bin/ai-link-coordinator-agent',
                 'profiles': [],
                 'worker_pin': None,
                 'served': True,
                 'description': 'Claude on the coordinator across the root-owned agent boundary'},
                {'endpoint': MAC_DIRECT_ENDPOINT,
                 'agent': 'codex',
                 'transport': 'ssh',
                 'host': MAC_DIRECT_HOST,
                 'wrapper': MAC_DIRECT_GATE,
                 'profiles': ['codex-darwin'],
                 'worker_pin': None,
                 'served': True,
                 'description': 'Codex on a macOS node over a pinned SSH transport'},
                LINUX_NODE_TRANSPORT],
 'lanes': [{'name': 'coordinator-claude',
            'host': 'coordinator',
            'agent': 'claude',
            'concurrency': 4,
            'description': 'Claude Code sessions on the coordinator',
            'endpoint': 'coordinator-local',
            'profile': 'claude-coordinator',
            'served_live': True,
            'inventory_only': False},
           {'name': 'mac-node-codex',
            'host': 'mac-node',
            'agent': 'codex',
            'concurrency': 1,
            'description': 'Codex CLI on a macOS node',
            'endpoint': MAC_DIRECT_ENDPOINT,
            'profile': 'codex-darwin',
            'served_live': True,
            'inventory_only': False},
           {'name': 'linux-node-codex',
            'host': 'linux-node',
            'agent': 'codex',
            'concurrency': 1,
            'description': 'Codex CLI on a Linux node',
            'endpoint': None,
            'profile': 'codex-linux',
            'served_live': True,
            'inventory_only': True}],
 'refused_lanes': {}}
