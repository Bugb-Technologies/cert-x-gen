#!/usr/bin/env ruby
# @id: d-ruby
# @name: d ruby
# @severity: high
require 'net/http'; require 'json'
b=Net::HTTP.get(URI("http://#{ENV['CERT_X_GEN_TARGET_HOST']}:#{ENV['CERT_X_GEN_TARGET_PORT']}/debug"))
puts JSON.generate(b.include?('CXG-MARKER') ? [{title:'debug page',severity:'high',description:'marker'}] : [])
