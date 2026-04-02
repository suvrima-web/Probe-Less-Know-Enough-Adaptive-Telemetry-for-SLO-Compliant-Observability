import json

def load_json_map(path):
    try:
        with open(path, 'r') as f:
            return dict(json.load(f))
    except FileNotFoundError:
        print("Error: config.json not found!")
        return None
    except json.JSONDecodeError:
        print("Error: Could not decode JSON. Check the file for syntax errors.")
        return None

def parse_hookpoint(hookpoint):
    """
    Parse hookpoint string to extract type and components.
    
    Returns:
        tuple: (hook_type, components)
        - For kprobe/kretprobe: ("kprobe", ["function_name"])
        - For tracepoint: ("tracepoint", ["category", "name"])
    """
    parts = hookpoint.split(":")
    hook_type = parts[0]
    
    if hook_type in ["kprobe", "kretprobe"]:
        return hook_type, parts[1:]
    elif hook_type == "tracepoint":
        # tracepoint:category:name
        return hook_type, parts[1:]
    else:
        raise ValueError(f"Unknown hookpoint type: {hook_type}")

def generate_sec_macro(hookpoint):
    """
    Generate SEC macro string based on hookpoint type.
    
    Examples:
        "kprobe:submit_bio" -> "kprobe/submit_bio"
        "kretprobe:ksys_write" -> "kretprobe/ksys_write"
        "tracepoint:block:block_bio_queue" -> "tracepoint/block/block_bio_queue"
    """
    hook_type, components = parse_hookpoint(hookpoint)
    
    if hook_type in ["kprobe", "kretprobe"]:
        return f"{hook_type}/{components[0]}"
    elif hook_type == "tracepoint":
        # tracepoint:category:name -> tracepoint/category/name
        return f"tracepoint/{components[0]}/{components[1]}"
    
    return hookpoint

def get_context_type(hookpoint):
    """
    Get the appropriate context type for the hookpoint.
    
    Returns:
        str: Context type for function signature
    """
    hook_type, components = parse_hookpoint(hookpoint)
    
    if hook_type in ["kprobe", "kretprobe"]:
        return "struct pt_regs *ctx"
    elif hook_type == "tracepoint":
        # For tracepoints, we can use a generic void* or specific trace_event_raw_* struct
        # Using void* for simplicity, cast inside function if needed
        return "void *ctx"
    
    return "struct pt_regs *ctx"

def generate_hook_id_enum(hookpoint):
    """
    Generate enum identifier from hookpoint.
    
    Examples:
        "kprobe:submit_bio" -> "H_KPROBE_SUBMIT_BIO"
        "tracepoint:block:block_bio_queue" -> "H_TRACEPOINT_BLOCK_BLOCK_BIO_QUEUE"
    """
    return "H_" + "_".join(hookpoint.upper().split(":"))

m = load_json_map("./../json-maps/hookpoint_to_func.json")

if m is None:
    print("Failed to load JSON map. Exiting.")
    exit(1)

# Generate reverse mapping: int -> hookpoint name
int_to_hookpoint = {}
enum_to_int = {}
for idx, hookpoint in enumerate(m.keys()):
    int_to_hookpoint[str(idx)] = hookpoint
    enum_name = generate_hook_id_enum(hookpoint)
    enum_to_int[enum_name] = idx

# Save reverse mapping to JSON file
with open("./int_to_hookpoint.json", "w") as f:
    json.dump(int_to_hookpoint, f, indent=2)

# Save enum to int mapping to JSON file
with open("./enum_to_int.json", "w") as f:
    json.dump(enum_to_int, f, indent=2)

print(f"Generated int_to_hookpoint.json with {len(int_to_hookpoint)} mappings")
print(f"Generated enum_to_int.json with {len(enum_to_int)} mappings")

with open("./ebpf_prog_temp.c", "w") as f:
    # Write header comment
    f.write("// Auto-generated eBPF program\n")
    f.write("// Generated from hookpoint_to_func.json\n\n")
    
    # Write enum for hook IDs
    f.write("enum HOOK_ID\n")
    f.write("{\n")
    for k in m.keys():
        hook_id = generate_hook_id_enum(k)
        f.write(f"    {hook_id},\n")
    f.write("};\n\n")
    
    # Write individual hook functions
    for k in m.keys():
        v = m[k]
        
        try:
            sec_name = generate_sec_macro(k)
            ctx_type = get_context_type(k)
            hook_id = generate_hook_id_enum(k)
            
            # Write SEC macro
            f.write(f'SEC("{sec_name}")\n')
            
            # Write function signature
            f.write(f"int {v}({ctx_type})\n")
            f.write("{\n")
            
            # Write function body
            f.write("    if (!check_pid_filter())\n")
            f.write("        return 0;\n")
            f.write("    struct event_t ev = {};\n")
            f.write(f"    fill_common(&ev, {hook_id});\n")
            f.write("    bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));\n")
            f.write("    return 0;\n")
            f.write("}\n\n")
            
        except ValueError as e:
            print(f"Warning: Skipping {k}: {e}")
            continue

print("Generated ebpf_prog_temp.c successfully!")