#!/usr/bin/env python3
"""
Generate hookpoint-to-function mappings from hookpoint_to_event.json

Input format (hookpoint_to_event.json):
{
  "kprobe:submit_bio": ["bio_submit"],
  "tracepoint:block:block_bio_queue": ["bio_submit"],
  "kprobe:vfs_write": ["disk_app_write_start1", "disk_app_write_start2"]
}

Output format (hookpoint_to_func.json):
{
  "kprobe:submit_bio": "on_kprobe_submit_bio",
  "tracepoint:block:block_bio_queue": "on_tracepoint_block_block_bio_queue",
  "kprobe:vfs_write": "on_kprobe_vfs_write"
}
"""

import json
import sys
from pathlib import Path


def extract_hookpoint_parts(hookpoint):
    """
    Extract the type and name parts from a hookpoint string.
    
    Examples:
        "kprobe:submit_bio" -> ("kprobe", "submit_bio")
        "kretprobe:ksys_write" -> ("kretprobe", "ksys_write")
        "tracepoint:block:block_bio_queue" -> ("tracepoint", "block_block_bio_queue")
    """
    parts = hookpoint.split(":", 1)
    if len(parts) != 2:
        raise ValueError(f"Invalid hookpoint format: {hookpoint}")
    
    hook_type = parts[0]
    hook_name = parts[1]
    
    # For tracepoints, replace remaining colons with underscores
    if hook_type == "tracepoint":
        hook_name = hook_name.replace(":", "_")
    
    return hook_type, hook_name


def generate_function_name(hookpoint):
    """
    Generate BPF function name from hookpoint.
    
    Format: on_{type}_{name}
    
    Examples:
        "kprobe:submit_bio" -> "on_kprobe_submit_bio"
        "kretprobe:ksys_write" -> "on_kretprobe_ksys_write"
        "tracepoint:block:block_bio_queue" -> "on_tracepoint_block_block_bio_queue"
    """
    hook_type, hook_name = extract_hookpoint_parts(hookpoint)
    return f"on_{hook_type}_{hook_name}"


def generate_hookpoint_to_func_mapping(input_file, output_file):
    """
    Read hookpoint_to_event.json and generate hookpoint_to_func.json
    
    Args:
        input_file: Path to hookpoint_to_event.json
        output_file: Path to output hookpoint_to_func.json
    """
    # Read input file
    try:
        with open(input_file, 'r') as f:
            hookpoint_to_event = json.load(f)
    except FileNotFoundError:
        print(f"Error: Input file '{input_file}' not found")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in '{input_file}': {e}")
        sys.exit(1)
    
    # Generate mapping
    hookpoint_to_func = {}
    
    for hookpoint in hookpoint_to_event.keys():
        try:
            func_name = generate_function_name(hookpoint)
            hookpoint_to_func[hookpoint] = func_name
        except ValueError as e:
            print(f"Warning: {e}")
            continue
    
    # Write output file
    try:
        with open(output_file, 'w') as f:
            json.dump(hookpoint_to_func, f, indent=2)
        print(f"✓ Generated {len(hookpoint_to_func)} mappings")
        print(f"✓ Output written to: {output_file}")
    except IOError as e:
        print(f"Error: Failed to write to '{output_file}': {e}")
        sys.exit(1)
    
    return hookpoint_to_func


def print_sample_output(mapping, limit=5):
    """Print sample entries from the generated mapping"""
    print(f"\nSample output (first {limit} entries):")
    print("-" * 80)
    for i, (hookpoint, func_name) in enumerate(mapping.items()):
        if i >= limit:
            break
        print(f'  "{hookpoint}": "{func_name}"')
    if len(mapping) > limit:
        print(f"  ... and {len(mapping) - limit} more entries")
    print("-" * 80)


def main():
    """Main entry point"""
    # Default file paths
    input_file = "./hookpoint_to_events.json"
    output_file = "temp.json"
    
    # Parse command line arguments
    if len(sys.argv) > 1:
        input_file = sys.argv[1]
    if len(sys.argv) > 2:
        output_file = sys.argv[2]
    
    print(f"Input file:  {input_file}")
    print(f"Output file: {output_file}")
    print()
    
    # Generate mapping
    mapping = generate_hookpoint_to_func_mapping(input_file, output_file)
    
    # Print sample
    print_sample_output(mapping)


if __name__ == "__main__":
    main()