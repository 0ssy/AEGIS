import os
import glob

# Find all .py and .md files that might have conflict markers
all_files = []
for root, dirs, files in os.walk('.'):
    # Skip .git directory
    if '.git' in root:
        continue
    for f in files:
        if f.endswith('.py') or f.endswith('.md') or f.endswith('.json') or f.endswith('.txt') or f.endswith('.md'):
            all_files.append(os.path.join(root, f))

fixed_count = 0
for fpath in all_files:
    try:
        with open(fpath, 'r') as f:
            content = f.read()
    except Exception:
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
        elif stripped.startswith('>>>>>>> '):
            continue
        elif not skip:
            new_lines.append(line)

    new_content = '\n'.join(new_lines)
    if content != new_content:
        with open(fpath, 'w') as f:
            f.write(new_content)
        print(f'Fixed: {fpath}')
        fixed_count += 1

print(f'\nTotal files fixed: {fixed_count}')
