require 'yaml'

def unsafe_eval(expr)
  # ruleid: H-RB-001
  eval(expr)
end

def unsafe_yaml(raw)
  # ruleid: H-RB-002
  YAML.load(raw)
end

def safe_yaml(raw)
  # ok: H-RB-002
  YAML.safe_load(raw)
end

def unsafe_marshal(blob)
  # ruleid: H-RB-003
  Marshal.load(blob)
end

def unsafe_open(target)
  # ruleid: H-RB-004
  Kernel.open(target)
end
