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

def explicitly_unsafe_yaml(raw)
  # ruleid: H-RB-002
  YAML.unsafe_load(raw)
end

def marshal_restore_alias(blob)
  # ruleid: H-RB-003
  Marshal.restore(blob)
  # ok: H-RB-003
  Marshal.dump(blob)
end

def verify_peer(context)
  # ruleid: H-RB-005
  context.verify_mode = OpenSSL::SSL::VERIFY_NONE
  # ok: H-RB-005
  context.verify_mode = OpenSSL::SSL::VERIFY_PEER
end

def evaluate_in_context(object, expression)
  # ruleid: H-RB-006
  object.instance_eval(expression)
  # ruleid: H-RB-006
  object.class_eval(expression, "rules.rb")
  # ruleid: H-RB-006
  object.module_eval(expression)
  # ruleid: H-RB-006
  instance_eval(expression)
  # ok: H-RB-006
  object.instance_eval { value }
end

def content_fingerprints(blob)
  # ruleid: H-RB-007
  Digest::MD5.hexdigest(blob)
  # ruleid: H-RB-007
  Digest::SHA1.digest(blob)
  # ok: H-RB-007
  Digest::SHA256.hexdigest(blob)
end

def render_rails(fragment, params)
  # ruleid: H-RB-008
  fragment.html_safe
  # ruleid: H-RB-008
  raw(fragment)
  # ok: H-RB-008
  "<b>static</b>".html_safe
  # ok: H-RB-008
  raw("<span>ok</span>")

  # ruleid: H-RB-009
  params.permit!
  # ok: H-RB-009
  params.permit(:name, :email)

  # ruleid: H-RB-010
  skip_before_action(:verify_authenticity_token)
  # ruleid: H-RB-010
  skip_forgery_protection()
  # ok: H-RB-010
  protect_from_forgery(with: :exception)

  # ruleid: H-RB-011
  render(inline: fragment)
  # ok: H-RB-011
  render(inline: "<p>static</p>")

  # ruleid: H-RB-012
  ERB.new(fragment)
  # ok: H-RB-012
  ERB.new("<p>static</p>")

  entry = Zip::Entry.new("archive.zip", "item")
  # ruleid: H-RB-013
  File.join("/tmp/out", entry.name)
  # ok: H-RB-013
  File.join("/tmp/out", "fixed.txt")

  # ruleid: H-RB-014
  JWT.decode(token, nil, false)
  # ok: H-RB-014
  JWT.decode(token, secret, true, algorithm: "HS256")

  # ruleid: H-RB-015
  opts = Nokogiri::XML::ParseOptions::NOENT
  # ok: H-RB-015
  safe_opts = Nokogiri::XML::ParseOptions::NONET

  # ruleid: H-RB-016
  config.force_ssl = false
  # ok: H-RB-016
  config.force_ssl = true
end
