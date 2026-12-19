def review(record, client, handler)
  config = YAML.safe_load(record)
  document = JSON.parse(record)
  client.verify_mode = OpenSSL::SSL::VERIFY_PEER
  handler.instance_eval { inspect }
  Digest::SHA256.hexdigest(record)
end
