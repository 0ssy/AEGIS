files = [
    'tests/test_node_agent.py',
    'tests/test_offhost_recovery_fetch.py',
    'tests/test_pki_backup.py',
    'tests/test_pki_backup_service.py',
    'tests/test_remote_gateway.py',
    'tests/test_remote_runtime_lifecycle_integration.py',
    'tests/test_storage.py',
    'tests/test_volume_encryption.py',
    'control_plane/providers.py',
]

for fpath in files:
    try:
        with open(fpath, 'r') as f:
            content = f.read()
    except FileNotFoundError:
        print(f'Not found: {fpath}')
        continue

    if '<<<<<<< HEAD' not in content:
        continue

    lines = content.split('\n')
    new_lines = []
    skip = False
    for line in lines:
        stripped = line.strip()
        if stripped == '<<<<<<< HEAD':
            skip = True
            continue
        elif stripped == '=======':
            skip = False
            continue
        elif stripped == '>>>>>>> origin/agent-run':
            continue
        elif not skip:
            new_lines.append(line)

    new_content = '\n'.join(new_lines)
    with open(fpath, 'w') as f:
        f.write(new_content)
    print(f'Fixed {fpath}')
