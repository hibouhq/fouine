def review(record, client, handler)
  config = YAML.unsafe_load(record)
  document = Marshal.restore(record)
  client.verify_mode = OpenSSL::SSL::VERIFY_NONE
  handler.instance_eval(record)
  Digest::SHA1.hexdigest(record)
end
