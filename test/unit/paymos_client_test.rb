# frozen_string_literal: true

require 'erb'
require 'json'
require 'minitest/autorun'
require 'rbconfig'
require 'yaml'

require_relative '../../lib/redmine_paymos'
require_relative '../../lib/redmine_paymos/client'

class PaymosClientTest < Minitest::Test
  PLUGIN_ROOT = File.expand_path('../..', __dir__)

  def test_post_signing_conformance_vector
    body = '{"amount":"10.00"}'
    body_sha256 = RedminePaymos::Client.body_hash(body)
    assert_equal 'e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53', body_sha256

    sts = RedminePaymos::Client.string_to_sign('1700000000', 'POST', '/v1/invoices', '', body)
    signature = RedminePaymos::Client.sign('sk_test_secret', sts)
    authorization = RedminePaymos::Client.authorization(
      'pk_test_key',
      'sk_test_secret',
      '1700000000',
      'POST',
      '/v1/invoices',
      '',
      body
    )

    assert_equal 'AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=', signature
    assert_equal 'HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=', authorization
  end

  def test_post_empty_body_signing_conformance_vector
    assert_equal '', RedminePaymos::Client.body_hash('')
    assert_equal '', RedminePaymos::Client.body_hash(nil)

    sts = RedminePaymos::Client.string_to_sign(
      '1700000000',
      'POST',
      '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
      '',
      ''
    )
    assert sts.end_with?("\n"), 'empty body must sign a trailing newline with empty body_hash'
    refute_includes sts, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'

    signature = RedminePaymos::Client.sign('sk_test_secret', sts)
    authorization = RedminePaymos::Client.authorization(
      'pk_test_key',
      'sk_test_secret',
      '1700000000',
      'POST',
      '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel',
      '',
      ''
    )

    assert_equal '3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=', signature
    assert_equal 'HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=', authorization
  end

  def test_get_query_signing_conformance_vector
    query = RedminePaymos::Client.build_query(
      status: %w[paid_over paid],
      project_id: 'prj/a',
      limit: 50
    )
    assert_equal '?limit=50&project_id=prj%2Fa&status=paid&status=paid_over', query

    sts = RedminePaymos::Client.string_to_sign('1700000000', 'GET', '/v1/invoices', query, '')
    signature = RedminePaymos::Client.sign('sk_test_secret', sts)
    assert_equal 'O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=', signature
  end

  def test_webhook_conformance_vector_and_dual_v1_rotation
    secret = 'whsec_test_secret'
    raw_body = '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
    expected_sig = '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b'
    dual_header = "t=1700000000,v1=#{'f' * 64},v1=#{expected_sig}"

    generated = RedminePaymos::Client.sign_webhook(
      raw_body: raw_body,
      timestamp: 1_700_000_000,
      secret: secret
    )
    assert_equal "t=1700000000,v1=#{expected_sig}", generated

    assert RedminePaymos::Client.verify_webhook(
      raw_body: raw_body,
      signature_header: dual_header,
      secret: secret,
      tolerance: 300,
      now: 1_700_000_000
    )

    # Uppercase hex v1 must also verify
    assert RedminePaymos::Client.verify_webhook(
      raw_body: raw_body,
      signature_header: "t=1700000000,v1=#{expected_sig.upcase}",
      secret: secret,
      tolerance: 300,
      now: 1_700_000_000
    )
  end

  def test_webhook_replay_window_and_tampering
    secret = 'whsec_test_secret'
    raw_body = '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
    header = RedminePaymos::Client.sign_webhook(raw_body: raw_body, timestamp: 1_700_000_000, secret: secret)

    # Exact 300s boundaries succeed
    assert RedminePaymos::Client.verify_webhook(raw_body: raw_body, signature_header: header, secret: secret, now: 1_700_000_300)
    assert RedminePaymos::Client.verify_webhook(raw_body: raw_body, signature_header: header, secret: secret, now: 1_699_999_700)

    # Beyond 300s stale or future fails
    refute RedminePaymos::Client.verify_webhook(raw_body: raw_body, signature_header: header, secret: secret, now: 1_700_000_301)
    assert_raises(RedminePaymos::TimestampSkewError) do
      RedminePaymos::Client.verify_webhook!(raw_body: raw_body, signature_header: header, secret: secret, now: 1_700_000_301)
    end
    assert_raises(RedminePaymos::TimestampSkewError) do
      RedminePaymos::Client.verify_webhook!(raw_body: raw_body, signature_header: header, secret: secret, now: 1_699_999_699)
    end

    # Tampered payload, wrong secret, malformed headers fail
    refute RedminePaymos::Client.verify_webhook(raw_body: "#{raw_body} ", signature_header: header, secret: secret, now: 1_700_000_000)
    refute RedminePaymos::Client.verify_webhook(raw_body: raw_body, signature_header: header, secret: 'whsec_wrong', now: 1_700_000_000)
    refute RedminePaymos::Client.verify_webhook(raw_body: raw_body, signature_header: '', secret: secret, now: 1_700_000_000)
    refute RedminePaymos::Client.verify_webhook(raw_body: raw_body, signature_header: 't=1700000000,t=1700000000,v1=abc', secret: secret, now: 1_700_000_000)
    refute RedminePaymos::Client.verify_webhook(raw_body: raw_body, signature_header: 't=notanumber,v1=abc', secret: secret, now: 1_700_000_000)
    refute RedminePaymos::Client.verify_webhook(raw_body: raw_body, signature_header: 't=1700000000', secret: secret, now: 1_700_000_000)
  end

  def test_fallback_constant_time_compare
    assert RedminePaymos::Client.fallback_secure_compare('abcdef0123', 'abcdef0123')
    refute RedminePaymos::Client.fallback_secure_compare('abcdef0123', 'abcdef0124')
    refute RedminePaymos::Client.fallback_secure_compare('short', 'longer')
  end

  def test_cancel_invoice_reason_validation_and_request
    captured = nil
    transport = lambda do |method, url, headers, body, _timeout|
      captured = { method: method, url: url, headers: headers, body: body }
      RedminePaymos::Response.new(
        status: 200,
        body: JSON.generate({ 'invoice_id' => 'inv_1', 'status' => 'cancelled' })
      )
    end

    client = RedminePaymos::Client.new(
      api_key: 'pk_test_key',
      api_secret: 'sk_test_secret',
      transport: transport,
      clock: -> { 1_700_000_000 }
    )

    ['', '   ', nil, 123, 'a' * 501].each do |invalid_reason|
      assert_raises(ArgumentError) { client.cancel_invoice('inv_1', reason: invalid_reason) }
    end

    # 1-char reason and 500-char reason are valid
    res_min = client.cancel_invoice('inv_1', reason: 'x')
    assert_equal 'cancelled', res_min['status']
    assert_equal 'POST', captured[:method]
    assert_equal 'https://api.paymos.io/v1/invoices/inv_1/cancel', captured[:url]
    assert_equal '{"reason":"x"}', captured[:body]
    assert_equal '1700000000', captured[:headers]['X-Request-Timestamp']
    assert captured[:headers]['Authorization'].start_with?('HMAC-SHA256 pk_test_key:')

    res_max = client.cancel_invoice('inv_1', reason: 'r' * 500)
    assert_equal 'cancelled', res_max['status']
  end

  def test_create_get_list_invoice_and_create_refund_mocked_http
    requests = []
    transport = lambda do |method, url, headers, body, _timeout|
      requests << { method: method, url: url, headers: headers, body: body }
      case [method, URI(url).path]
      when ['POST', '/v1/invoices']
        RedminePaymos::Response.new(
          status: 201,
          body: JSON.generate({
            'invoice_id' => 'inv_prod_1',
            'project_id' => 'prj_1',
            'status' => 'awaiting_client',
            'is_final' => false,
            'is_test' => true,
            'payment_url' => 'https://pay.paymos.io/i/inv_prod_1',
            'order' => { 'external_id' => 'order-1', 'amount' => '47.00', 'currency' => 'USD' }
          })
        )
      when ['GET', '/v1/invoices/inv_prod_1']
        RedminePaymos::Response.new(
          status: 200,
          body: JSON.generate({ 'invoice_id' => 'inv_prod_1', 'status' => 'paid' })
        )
      when ['GET', '/v1/invoices']
        RedminePaymos::Response.new(
          status: 200,
          body: JSON.generate({ 'items' => [{ 'invoice_id' => 'inv_prod_1' }], 'next_cursor' => nil })
        )
      when ['POST', '/v1/refunds']
        RedminePaymos::Response.new(
          status: 201,
          body: JSON.generate({
            'withdrawal_id' => 'wdr_1',
            'invoice_id' => 'inv_prod_1',
            'mode' => 'full',
            'status' => 'pending'
          })
        )
      else
        raise "Unexpected request: #{method} #{url}"
      end
    end

    client = RedminePaymos::Client.new(
      api_key: 'pk_test_key',
      api_secret: 'sk_test_secret',
      project_id: 'prj_1',
      transport: transport,
      clock: -> { 1_700_000_000 }
    )

    invoice = client.create_invoice(
      amount: '47.00',
      currency: 'USD',
      external_order_id: 'order-1',
      products: [{ title: 'Studio Pro', description: 'One-month access', quantity: 2, unit_amount: '24.50' }]
    )
    assert_equal 'inv_prod_1', invoice['invoice_id']
    assert_equal 'https://pay.paymos.io/i/inv_prod_1', invoice['payment_url']
    assert_equal 'https://api.paymos.io/v1/invoices', requests[0][:url]
    assert_equal "paymos-redmine/#{RedminePaymos::VERSION}", requests[0][:headers]['User-Agent']
    assert_equal 'paymos-redmine/1.0.1', requests[0][:headers]['User-Agent']

    fetched = client.get_invoice('inv_prod_1')
    assert_equal 'paid', fetched['status']

    list = client.list_invoices(limit: 50, project_id: 'prj/a', status: %w[paid_over paid])
    assert_equal 1, list['items'].length
    assert_equal 'https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over', requests[2][:url]
    assert_equal 'HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=', requests[2][:headers]['Authorization']

    refund = client.create_refund(invoice_id: 'inv_prod_1', mode: 'full', external_order_id: 'refund-1')
    assert_equal 'wdr_1', refund['withdrawal_id']
    assert_equal 'https://api.paymos.io/v1/refunds', requests[3][:url]

    assert_raises(ArgumentError) do
      client.create_refund(invoice_id: 'inv_prod_1', mode: 'partial', external_order_id: 'refund-2')
    end
  end

  def test_rfc7807_problem_details_errors
    flat_body = JSON.generate({
      'type' => 'about:blank',
      'title' => 'Conflict',
      'status' => 409,
      'detail' => 'Conflict.',
      'code' => 'conflict',
      'field' => 'client_request_id'
    })
    flat_client = RedminePaymos::Client.new(
      api_key: 'pk_test_key',
      api_secret: 'sk_test_secret',
      transport: ->(*_) { RedminePaymos::Response.new(status: 409, body: flat_body) }
    )

    conflict = assert_raises(RedminePaymos::ConflictError) do
      flat_client.create_invoice(project_id: 'prj_1', amount: '10.00', currency: 'USD', external_order_id: 'dup-1')
    end
    assert_equal 409, conflict.status
    assert_equal 'conflict', conflict.code
    assert_equal 'client_request_id', conflict.field
    assert_equal 'Conflict.', conflict.detail
    assert_equal 'about:blank', conflict.type

    multi_body = JSON.generate({
      'type' => 'about:blank',
      'title' => 'Bad Request',
      'status' => 400,
      'detail' => 'Validation failed.',
      'code' => 'validation_failed',
      'errors' => [
        { 'code' => 'field_required', 'field' => 'address', 'message' => 'Required.' }
      ]
    })
    multi_client = RedminePaymos::Client.new(
      api_key: 'pk_test_key',
      api_secret: 'sk_test_secret',
      transport: ->(*_) { RedminePaymos::Response.new(status: 400, body: multi_body) }
    )

    validation = assert_raises(RedminePaymos::ValidationError) do
      multi_client.create_invoice(project_id: 'prj_1', amount: '10.00', currency: 'USD', external_order_id: 'bad-1')
    end
    assert_equal 400, validation.status
    assert_equal 'validation_failed', validation.code
    assert_equal 1, validation.errors.length
    assert_equal 'field_required', validation.errors[0]['code']
    assert_equal 'address', validation.errors[0]['field']

    assert_kind_of RedminePaymos::AuthenticationError, RedminePaymos.api_error(403, '{}')
    assert_kind_of RedminePaymos::PermissionError, RedminePaymos.api_error(403, '{}')
    assert_kind_of RedminePaymos::NotFoundError, RedminePaymos.api_error(404, '{}')
    assert_kind_of RedminePaymos::RateLimitError, RedminePaymos.api_error(429, '{}')
    assert_kind_of RedminePaymos::ServerError, RedminePaymos.api_error(503, '{}')
    assert_kind_of RedminePaymos::UnavailableError, RedminePaymos.api_error(503, '{}')
  end

  def test_base_url_validation
    [
      'http://api.paymos.io',
      'https://api.paymos.io/v1',
      'https://api.paymos.io/proxy',
      'https://api.paymos.io///',
      'https://api.paymos.io//',
      'https://api.paymos.io?a=1',
      'https://api.paymos.io#frag',
      'https://user:pass@api.paymos.io',
      'https://api%2epaymos.io',
      'https://169.254.169.254',
      'https://127.0.0.1',
      'https://10.0.0.1',
      'https://[::1]',
      'https://[::ffff:127.0.0.1]',
      'https://[fe80::1%25eth0]',
      'https://0x7f000001',
      'https://2130706433',
      'https://127.1',
      'https://localhost',
      'https://sub.localhost',
      'https://svc.local',
      'https://meta.internal',
      'https://box.localdomain',
      'https://router.home.arpa',
      'https://metadata.google.internal',
      'http://127.0.0.1:4567',
      'http://localhost:4567',
      'http://[::1]:4567',
      'http://[::1]'
    ].each do |bad_url|
      assert_raises(RedminePaymos::ConfigurationError, "expected #{bad_url} to be rejected") do
        RedminePaymos::Client.new(api_key: 'pk_test_key', api_secret: 'sk_test_secret', base_url: bad_url)
      end
    end

    # Even with explicit allow_loopback_http: true, non-loopback HTTP, paths, userinfo, and HTTPS IP literals remain rejected
    [
      'http://api.paymos.io',
      'http://169.254.169.254',
      'http://user@127.0.0.1:4567',
      'http://127.0.0.1:4567/proxy',
      'http://127.0.0.1:4567///',
      'https://169.254.169.254'
    ].each do |bad_url|
      assert_raises(RedminePaymos::ConfigurationError, "expected #{bad_url} to be rejected even with opt-in") do
        RedminePaymos::Client.new(
          api_key: 'pk_test_key',
          api_secret: 'sk_test_secret',
          base_url: bad_url,
          allow_loopback_http: true
        )
      end
    end

    loopback = RedminePaymos::Client.new(
      api_key: 'pk_test_key',
      api_secret: 'sk_test_secret',
      base_url: 'http://127.0.0.1:4567',
      allow_loopback_http: true
    )
    assert_equal 'http://127.0.0.1:4567', loopback.base_url

    localhost_loopback = RedminePaymos::Client.new(
      api_key: 'pk_test_key',
      api_secret: 'sk_test_secret',
      base_url: 'http://localhost:4567',
      allow_loopback_http: true
    )
    assert_equal 'http://localhost:4567', localhost_loopback.base_url

    ipv6_loopback = RedminePaymos::Client.new(
      api_key: 'pk_test_key',
      api_secret: 'sk_test_secret',
      base_url: 'http://[::1]:4567',
      allow_loopback_http: true
    )
    assert_equal 'http://[::1]:4567', ipv6_loopback.base_url

    ipv6_default_port = RedminePaymos::Client.new(
      api_key: 'pk_test_key',
      api_secret: 'sk_test_secret',
      base_url: 'http://[::1]',
      allow_loopback_http: true
    )
    assert_equal 'http://[::1]', ipv6_default_port.base_url
  end

  def test_create_invoice_omits_network_for_fiat_and_emits_for_crypto
    requests = []
    transport = lambda do |method, url, headers, body, _timeout|
      requests << { method: method, url: url, headers: headers, body: body }
      RedminePaymos::Response.new(
        status: 201,
        body: JSON.generate({
          'invoice_id' => 'inv_net_1',
          'status' => 'awaiting_client',
          'payment_url' => 'https://pay.paymos.io/i/inv_net_1'
        })
      )
    end

    client = RedminePaymos::Client.new(
      api_key: 'pk_test_key',
      api_secret: 'sk_test_secret',
      project_id: 'prj_1',
      transport: transport,
      clock: -> { 1_700_000_000 }
    )

    # Fiat USD must omit network even when caller supplies one
    client.create_invoice(amount: '49.50', currency: 'USD', external_order_id: 'fiat-1', network: 'TRC20')
    fiat_wire = JSON.parse(requests[0][:body])
    assert_equal 'USD', fiat_wire['currency']
    refute fiat_wire.key?('network'), 'fiat invoice wire payload must omit network'

    # Fiat EUR with whitespace network also omits network
    client.create_invoice(amount: '20.00', currency: 'eur', external_order_id: 'fiat-2', network: '   ')
    eur_wire = JSON.parse(requests[1][:body])
    assert_equal 'EUR', eur_wire['currency']
    refute eur_wire.key?('network'), 'fiat invoice with blank network must omit network'

    # Supported crypto asset USDT + lowercase trc20 emits uppercase TRC20
    client.create_invoice(amount: '49.50', currency: 'usdt', external_order_id: 'crypto-1', network: 'trc20')
    usdt_wire = JSON.parse(requests[2][:body])
    assert_equal 'USDT', usdt_wire['currency']
    assert_equal 'TRC20', usdt_wire['network']

    # Supported crypto asset XAUT + erc20 emits ERC20
    client.create_invoice(amount: '0.10', currency: 'XAUT', external_order_id: 'crypto-2', network: 'erc20')
    xaut_wire = JSON.parse(requests[3][:body])
    assert_equal 'XAUT', xaut_wire['currency']
    assert_equal 'ERC20', xaut_wire['network']

    # Crypto asset with blank network omits network
    client.create_invoice(amount: '15.00', currency: 'USDC', external_order_id: 'crypto-3', network: '   ')
    usdc_wire = JSON.parse(requests[4][:body])
    assert_equal 'USDC', usdc_wire['currency']
    refute usdc_wire.key?('network'), 'blank network must be omitted even for crypto invoices'

    # Controller also drops network for fiat and preserves normalized network for crypto
    ensure_controllers_loaded!
    controller_calls = []
    fake_client = Object.new
    fake_client.define_singleton_method(:create_invoice) do |**kwargs|
      controller_calls << kwargs
      { 'invoice_id' => 'inv_ctrl_net', 'payment_url' => 'https://pay.paymos.io/i/inv_ctrl_net' }
    end

    with_current_user(StubUser.new(42, false, false)) do
      fiat_ctrl = PaymosInvoicesController.new
      fiat_ctrl.instance_variable_set(:@project, Struct.new(:identifier).new('billing'))
      fiat_ctrl.params = { amount: '10.00', currency: 'USD', network: 'TRC20', external_order_id: 'ctrl-fiat' }
      fiat_ctrl.format_mode = :json
      fiat_ctrl.define_singleton_method(:build_client) { fake_client }
      fiat_ctrl.create
      assert_nil controller_calls[0][:network]

      crypto_ctrl = PaymosInvoicesController.new
      crypto_ctrl.instance_variable_set(:@project, Struct.new(:identifier).new('billing'))
      crypto_ctrl.params = { amount: '10.00', currency: 'usdt', network: 'trc20', external_order_id: 'ctrl-crypto' }
      crypto_ctrl.format_mode = :json
      crypto_ctrl.define_singleton_method(:build_client) { fake_client }
      crypto_ctrl.create
      assert_equal 'USDT', controller_calls[1][:currency]
      assert_equal 'TRC20', controller_calls[1][:network]
    end
  end

  def test_default_transport_passes_unbracketed_ipv6_hostname_to_net_http_start
    captured = nil
    fake_response = Struct.new(:code, :body, :to_hash).new(
      '200',
      '{"invoice_id":"inv_v6","status":"paid"}',
      { 'content-type' => ['application/json'] }
    )
    fake_http = Object.new
    fake_http.define_singleton_method(:request) { |_req| fake_response }

    net_http_singleton = Net::HTTP.singleton_class
    net_http_singleton.alias_method(:__paymos_orig_start, :start)
    net_http_singleton.remove_method(:start)
    net_http_singleton.define_method(:start) do |host, port, **opts, &block|
      captured = { host: host, port: port, opts: opts }
      block.call(fake_http)
    end

    begin
      client = RedminePaymos::Client.new(
        api_key: 'pk_test_key',
        api_secret: 'sk_test_secret',
        base_url: 'http://[::1]:4567',
        allow_loopback_http: true,
        clock: -> { 1_700_000_000 }
      )
      result = client.get_invoice('inv_v6')
      assert_equal 'inv_v6', result['invoice_id']
      refute_nil captured
      assert_equal '::1', captured[:host]
      refute_equal '[::1]', captured[:host]
      assert_equal 4567, captured[:port]
      assert_equal false, captured[:opts][:use_ssl]
    ensure
      net_http_singleton.remove_method(:start)
      net_http_singleton.alias_method(:start, :__paymos_orig_start)
      net_http_singleton.remove_method(:__paymos_orig_start)
    end
  end

  def test_zeitwerk_autoload_and_reload_compliance
    script = <<~'RUBY'
      root = ARGV.fetch(0)
      require File.join(root, 'lib/redmine_paymos.rb')

      expected_errors = %i[
        Error ConfigurationError SignatureMismatchError TimestampSkewError ApiError
        ValidationError AuthenticationError PermissionError NotFoundError ConflictError
        GoneError RateLimitError ServerError UnavailableError
      ]
      raise 'VERSION missing' unless RedminePaymos::VERSION == '1.0.1'
      raise 'DEFAULT_BASE_URL missing' unless RedminePaymos::DEFAULT_BASE_URL == 'https://api.paymos.io'
      raise 'Response missing' unless defined?(RedminePaymos::Response)
      expected_errors.each do |name|
        raise "Missing error class: #{name}" unless RedminePaymos.const_defined?(name, false)
      end
      raise 'Client must not be loaded by lib/redmine_paymos.rb alone' if RedminePaymos.const_defined?(:Client, false)

      before_constants = RedminePaymos.constants(false).sort
      require File.join(root, 'lib/redmine_paymos/client.rb')
      after_constants = RedminePaymos.constants(false).sort
      added = after_constants - before_constants
      raise "client.rb defined non-matching constants: #{added.inspect}" unless added == [:Client]

      # Simulate Zeitwerk reload in development mode
      Object.send(:remove_const, :RedminePaymos)
      load File.join(root, 'lib/redmine_paymos.rb')
      load File.join(root, 'lib/redmine_paymos/client.rb')
      raise 'Reload failed for VERSION' unless RedminePaymos::VERSION == '1.0.1'
      raise 'Reload failed for Client' unless RedminePaymos::Client::DEFAULT_BASE_URL == 'https://api.paymos.io'

      # Simulate init.rb under Rails.autoloaders (must not require_relative lib files)
      rails_stub = Module.new do
        def self.autoloaders = Object.new
      end
      Object.const_set(:Rails, rails_stub)
      registered = {}
      redmine_mod = Module.new
      plugin_cls = Class.new do
        define_singleton_method(:register) do |id, &blk|
          dsl = Object.new
          data = {}
          %i[name author description version url author_url requires_redmine settings].each do |m|
            dsl.define_singleton_method(m) { |val| data[m] = val }
          end
          dsl.define_singleton_method(:project_module) { |_m, &_b| nil }
          dsl.instance_eval(&blk)
          registered[id] = data
        end
      end
      redmine_mod.const_set(:Plugin, plugin_cls)
      Object.const_set(:Redmine, redmine_mod)

      require_calls = []
      kernel_mod = Module.new do
        define_method(:require_relative) do |path|
          require_calls << path
          super(path)
        end
      end
      Object.prepend(kernel_mod)
      load File.join(root, 'init.rb')
      raise "init.rb called require_relative under Rails.autoloaders: #{require_calls.inspect}" unless require_calls.empty?
      raise 'init.rb version mismatch' unless registered.dig(:redmine_paymos, :version) == '1.0.1'

      puts 'ZEITWERK_OK'
    RUBY

    output = IO.popen([RbConfig.ruby, '-e', script, PLUGIN_ROOT], err: %i[child out], &:read)
    assert $?.success?, "Zeitwerk simulation failed:\n#{output}"
    assert_includes output, 'ZEITWERK_OK'
  end

  def test_webhook_fail_closed_for_empty_whitespace_and_nil_secrets
    ensure_controllers_loaded!

    now = Time.now.to_i
    raw_body = '{"event_id":"evt_fail_closed","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    header = RedminePaymos::Client.sign_webhook(raw_body: raw_body, timestamp: now, secret: 'whsec_test_secret')

    ['', '   ', nil].each do |bad_secret|
      assert_raises(ArgumentError) do
        RedminePaymos::Client.verify_webhook(
          raw_body: raw_body,
          signature_header: header,
          secret: bad_secret,
          now: now
        )
      end
      assert_raises(ArgumentError) do
        RedminePaymos::Client.verify_webhook!(
          raw_body: raw_body,
          signature_header: header,
          secret: bad_secret,
          now: now
        )
      end

      Setting.plugin_redmine_paymos = { 'webhook_secret' => bad_secret }
      Redmine::Hook.calls.clear
      warnings = []
      stub_logger = Object.new
      stub_logger.define_singleton_method(:warn) { |msg| warnings << msg }

      ctrl = PaymosWebhooksController.new
      ctrl.define_singleton_method(:logger) { stub_logger }
      ctrl.request = StubRequest.new(raw_body, { 'X-Webhook-Signature' => header })
      ctrl.receive
      assert_problem_response(
        ctrl,
        expected_status: 401,
        expected_title: 'Unauthorized',
        expected_code: 'invalid_signature',
        expected_detail: 'Invalid webhook signature.',
        forbidden_substrings: ['not configured', 'webhook_not_configured', 'webhook_secret']
      )
      assert_equal 1, warnings.length
      assert_includes warnings[0], 'webhook_secret is not configured'
      assert_empty Redmine::Hook.calls
    end
  end

  def test_init_rb_plugin_metadata_routes_locale_and_settings_template
    registered = {}

    plugin_dsl = Class.new do
      attr_reader :data

      def initialize(id)
        @data = { id: id, modules: {} }
      end

      def name(val) = @data[:name] = val
      def author(val) = @data[:author] = val
      def description(val) = @data[:description] = val
      def version(val) = @data[:version] = val
      def url(val) = @data[:url] = val
      def author_url(val) = @data[:author_url] = val
      def requires_redmine(opts) = @data[:requires_redmine] = opts
      def settings(opts) = @data[:settings] = opts

      def project_module(mod_name, &block)
        perms = {}
        mod_dsl = Object.new
        mod_dsl.define_singleton_method(:permission) do |perm_name, actions, opts = {}|
          perms[perm_name] = { actions: actions, opts: opts }
        end
        mod_dsl.instance_eval(&block)
        @data[:modules][mod_name] = perms
      end
    end

    redmine_mod = Module.new
    plugin_cls = Class.new do
      define_singleton_method(:register) do |id, &block|
        dsl = plugin_dsl.new(id)
        dsl.instance_eval(&block)
        registered[id] = dsl.data
      end
    end
    redmine_mod.const_set(:Plugin, plugin_cls)

    sandbox = Module.new
    sandbox.const_set(:Redmine, redmine_mod)
    sandbox.module_eval(File.read(File.join(PLUGIN_ROOT, 'init.rb')), File.join(PLUGIN_ROOT, 'init.rb'))

    meta = registered[:redmine_paymos]
    refute_nil meta
    assert_equal 'Paymos Crypto Payments', meta[:name]
    assert_equal 'Paymos Labs', meta[:author]
    assert_equal '1.0.1', meta[:version]
    assert_equal 'https://paymos.io', meta[:url]
    assert_equal 'https://paymos.io', meta[:author_url]
    assert_equal({ version_or_higher: '5.0.0' }, meta[:requires_redmine])
    assert_equal 'settings/paymos_settings', meta[:settings][:partial]
    defaults = meta[:settings][:default]
    assert_equal 'https://api.paymos.io', defaults['base_url']
    assert_equal 'USD', defaults['default_currency']
    %w[api_key api_secret project_id webhook_secret base_url default_currency].each do |key|
      assert defaults.key?(key), "missing default setting key: #{key}"
    end
    assert_equal({ paymos_invoices: [:create] }, meta[:modules][:paymos][:create_paymos_invoices][:actions])

    # Validate routes.rb DSL declarations
    routes = []
    route_dsl = Object.new
    route_dsl.define_singleton_method(:post) { |path, to:, as: nil| routes << { path: path, to: to, as: as } }
    route_dsl.instance_eval(File.read(File.join(PLUGIN_ROOT, 'config/routes.rb')))
    assert_equal(
      [
        { path: 'paymos/webhook', to: 'paymos_webhooks#receive', as: 'paymos_webhook' },
        { path: 'projects/:project_id/paymos/invoices', to: 'paymos_invoices#create', as: 'project_paymos_invoices' }
      ],
      routes
    )

    # Validate locale YAML and ERB compilation
    locale = YAML.safe_load_file(File.join(PLUGIN_ROOT, 'config/locales/en.yml'))
    assert_equal 'Paymos Crypto Payments', locale.dig('en', 'project_module_paymos')
    refute locale.fetch('en').key?('error_paymos_not_configured'), 'unused locale key should not remain'
    refute_includes locale.dig('en', 'text_paymos_default_currency_info'), 'Three-letter'
    erb_src = ERB.new(File.read(File.join(PLUGIN_ROOT, 'app/views/settings/_paymos_settings.html.erb'))).src
    RubyVM::InstructionSequence.compile(erb_src)
  end

  def test_webhook_and_invoice_controllers_behavior
    ensure_controllers_loaded!

    secret = 'whsec_test_secret'
    now = Time.now.to_i
    raw_body = '{"event_id":"evt_live_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":true}}'
    valid_sig = RedminePaymos::Client.sign_webhook(raw_body: raw_body, timestamp: now, secret: secret)

    Setting.plugin_redmine_paymos = {
      'api_key' => 'pk_test_key',
      'api_secret' => 'sk_test_secret',
      'project_id' => 'prj_1',
      'webhook_secret' => secret,
      'base_url' => 'https://api.paymos.io',
      'default_currency' => 'USD'
    }
    Redmine::Hook.calls.clear

    # Valid webhook request
    hook_ctrl = PaymosWebhooksController.new
    hook_ctrl.request = StubRequest.new(raw_body, { 'X-Webhook-Signature' => valid_sig })
    hook_ctrl.receive
    assert_equal :ok, hook_ctrl.rendered[:status]
    assert_equal true, hook_ctrl.rendered[:json][:received]
    assert_equal 'evt_live_1', hook_ctrl.rendered[:json][:event_id]
    assert_equal 1, Redmine::Hook.calls.length
    assert_equal :paymos_webhook_received, Redmine::Hook.calls[0][:hook]

    # Strict X-Webhook-Signature header only: missing header must return 401 RFC 9457 ProblemDetails
    missing_ctrl = PaymosWebhooksController.new
    missing_ctrl.request = StubRequest.new(raw_body, { 'X-Signature' => valid_sig })
    missing_ctrl.receive
    assert_problem_response(
      missing_ctrl,
      expected_status: 401,
      expected_title: 'Unauthorized',
      expected_code: 'invalid_signature'
    )

    # Signed invalid JSON returns 400 RFC 9457 ProblemDetails
    bad_json = '{not-json'
    bad_json_sig = RedminePaymos::Client.sign_webhook(raw_body: bad_json, timestamp: now, secret: secret)
    bad_json_ctrl = PaymosWebhooksController.new
    bad_json_ctrl.request = StubRequest.new(bad_json, { 'X-Webhook-Signature' => bad_json_sig })
    bad_json_ctrl.receive
    assert_problem_response(
      bad_json_ctrl,
      expected_status: 400,
      expected_title: 'Bad Request',
      expected_code: 'invalid_json'
    )

    # Verify CSRF and login skips apply only to :receive
    assert PaymosWebhooksController.skipped_actions.any? { |s| s[:filter] == :verify_authenticity_token && s[:opts][:only] == [:receive] }
    assert PaymosWebhooksController.skipped_actions.any? { |s| s[:filter] == :check_if_login_required && s[:opts][:only] == [:receive] }

    # Authenticated invoice creation (HTML redirect + JSON response)
    assert_includes PaymosInvoicesController.before_actions, :find_project_by_project_id
    assert_includes PaymosInvoicesController.before_actions, :authorize

    fake_client = Object.new
    fake_client.define_singleton_method(:create_invoice) do |**kwargs|
      {
        'invoice_id' => 'inv_ctrl_1',
        'status' => 'awaiting_client',
        'payment_url' => 'https://pay.paymos.io/i/inv_ctrl_1',
        'order' => { 'amount' => kwargs[:amount], 'currency' => kwargs[:currency] }
      }
    end

    with_current_user(StubUser.new(42, false, false)) do
      html_ctrl = PaymosInvoicesController.new
      html_ctrl.instance_variable_set(:@project, Struct.new(:identifier).new('billing'))
      html_ctrl.params = { amount: '25.00', currency: 'usd' }
      html_ctrl.format_mode = :html
      html_ctrl.define_singleton_method(:build_client) { fake_client }
      html_ctrl.create
      assert_equal 'https://pay.paymos.io/i/inv_ctrl_1', html_ctrl.redirected[:url]
      assert_equal true, html_ctrl.redirected[:opts][:allow_other_host]

      json_ctrl = PaymosInvoicesController.new
      json_ctrl.instance_variable_set(:@project, Struct.new(:identifier).new('billing'))
      json_ctrl.params = { amount: '25.00', external_order_id: 'rm-101' }
      json_ctrl.format_mode = :json
      json_ctrl.define_singleton_method(:build_client) { fake_client }
      json_ctrl.create
      assert_equal :created, json_ctrl.rendered[:status]
      assert_equal 'inv_ctrl_1', json_ctrl.rendered[:json]['invoice_id']

      bad_amount_ctrl = PaymosInvoicesController.new
      bad_amount_ctrl.instance_variable_set(:@project, Struct.new(:identifier).new('billing'))
      bad_amount_ctrl.params = { amount: '0.00' }
      bad_amount_ctrl.format_mode = :json
      bad_amount_ctrl.create
      assert_problem_response(
        bad_amount_ctrl,
        expected_status: 422,
        expected_title: 'Unprocessable Entity',
        expected_code: 'invalid_invoice_request'
      )

      # Ensure ApplicationController#render_error(arg) is NOT shadowed by PaymosInvoicesController
      assert_equal ApplicationController, PaymosInvoicesController.instance_method(:render_error).owner
      core_arg = { status: 403, message: :notice_not_authorized }
      bad_amount_ctrl.render_error(core_arg)
      assert_equal core_arg, bad_amount_ctrl.core_render_error_arg
    end
  end

  def test_webhook_controller_rfc9457_problem_details_and_zero_leakage
    ensure_controllers_loaded!

    secret = 'whsec_test_secret_leak_check'
    now = Time.now.to_i
    raw_body = '{"event_id":"evt_pd_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":true}}'
    Setting.plugin_redmine_paymos = { 'webhook_secret' => secret }
    Redmine::Hook.calls.clear

    # 1. Timestamp outside replay window (stale and future) -> uniform 401 invalid_signature (no config-presence oracle)
    stale_sig = RedminePaymos::Client.sign_webhook(raw_body: raw_body, timestamp: now - 301, secret: secret)
    stale_ctrl = PaymosWebhooksController.new
    stale_ctrl.request = StubRequest.new(raw_body, { 'X-Webhook-Signature' => stale_sig })
    stale_ctrl.receive
    assert_problem_response(
      stale_ctrl,
      expected_status: 401,
      expected_title: 'Unauthorized',
      expected_code: 'invalid_signature',
      expected_detail: 'Invalid webhook signature.',
      forbidden_substrings: [secret, '301', 'timestamp', 'replay']
    )
    assert_empty Redmine::Hook.calls

    future_sig = RedminePaymos::Client.sign_webhook(raw_body: raw_body, timestamp: now + 301, secret: secret)
    future_ctrl = PaymosWebhooksController.new
    future_ctrl.request = StubRequest.new(raw_body, { 'X-Webhook-Signature' => future_sig })
    future_ctrl.receive
    assert_problem_response(
      future_ctrl,
      expected_status: 401,
      expected_title: 'Unauthorized',
      expected_code: 'invalid_signature',
      expected_detail: 'Invalid webhook signature.',
      forbidden_substrings: [secret, 'timestamp', 'replay']
    )

    # 2. Invalid signature (wrong secret / tampered payload) -> uniform 401 invalid_signature
    wrong_sig = RedminePaymos::Client.sign_webhook(raw_body: raw_body, timestamp: now, secret: 'whsec_other')
    wrong_ctrl = PaymosWebhooksController.new
    wrong_ctrl.request = StubRequest.new(raw_body, { 'X-Webhook-Signature' => wrong_sig })
    wrong_ctrl.receive
    assert_problem_response(
      wrong_ctrl,
      expected_status: 401,
      expected_title: 'Unauthorized',
      expected_code: 'invalid_signature',
      expected_detail: 'Invalid webhook signature.',
      forbidden_substrings: [secret, 'whsec_other']
    )

    # 2b. Verify byte-for-byte identical 401 response across empty secret, stale timestamp, and invalid signature
    Setting.plugin_redmine_paymos = { 'webhook_secret' => '' }
    unconfigured_ctrl = PaymosWebhooksController.new
    unconfigured_ctrl.request = StubRequest.new(raw_body, { 'X-Webhook-Signature' => stale_sig })
    unconfigured_ctrl.receive
    assert_equal JSON.generate(wrong_ctrl.rendered[:json]), JSON.generate(unconfigured_ctrl.rendered[:json])
    assert_equal JSON.generate(wrong_ctrl.rendered[:json]), JSON.generate(stale_ctrl.rendered[:json])
    assert_equal wrong_ctrl.rendered[:status], unconfigured_ctrl.rendered[:status]
    assert_equal wrong_ctrl.rendered[:content_type], unconfigured_ctrl.rendered[:content_type]
    Setting.plugin_redmine_paymos = { 'webhook_secret' => secret }

    # 3. Signed invalid JSON -> 400 invalid_json (never leaks JSON::ParserError message or raw token)
    bad_json = '{LEAK_JSON_TOKEN_987'
    bad_json_sig = RedminePaymos::Client.sign_webhook(raw_body: bad_json, timestamp: now, secret: secret)
    bad_json_ctrl = PaymosWebhooksController.new
    bad_json_ctrl.request = StubRequest.new(bad_json, { 'X-Webhook-Signature' => bad_json_sig })
    bad_json_ctrl.receive
    assert_problem_response(
      bad_json_ctrl,
      expected_status: 400,
      expected_title: 'Bad Request',
      expected_code: 'invalid_json',
      forbidden_substrings: ['LEAK_JSON_TOKEN_987', 'unexpected token', 'JSON::ParserError']
    )

    # 4. Signed malformed event payloads -> 400 invalid_payload
    [
      '[1,2,3]',
      '"just-a-string"',
      '{"event_type":"invoice.paid"}',
      '{"event_id":"   ","event_type":"invoice.paid"}',
      '{"event_id":"evt_1","event_type":""}'
    ].each do |malformed|
      malformed_sig = RedminePaymos::Client.sign_webhook(raw_body: malformed, timestamp: now, secret: secret)
      malformed_ctrl = PaymosWebhooksController.new
      malformed_ctrl.request = StubRequest.new(malformed, { 'X-Webhook-Signature' => malformed_sig })
      malformed_ctrl.receive
      assert_problem_response(
        malformed_ctrl,
        expected_status: 400,
        expected_title: 'Bad Request',
        expected_code: 'invalid_payload',
        forbidden_substrings: [secret]
      )
    end

    # 5. Exception message injected from verify_webhook! -> never leaked over HTTP
    singleton = RedminePaymos::Client.singleton_class
    singleton.alias_method(:__paymos_orig_verify_webhook_bang, :verify_webhook!)
    begin
      singleton.remove_method(:verify_webhook!)
      singleton.define_method(:verify_webhook!) do |**_kwargs|
        raise RedminePaymos::SignatureMismatchError, 'INTERNAL_VERIFY_LEAK_sk_live_secret_123'
      end

      leak_ctrl = PaymosWebhooksController.new
      leak_ctrl.request = StubRequest.new(raw_body, { 'X-Webhook-Signature' => 't=1,v1=aa' })
      leak_ctrl.receive
      assert_problem_response(
        leak_ctrl,
        expected_status: 401,
        expected_title: 'Unauthorized',
        expected_code: 'invalid_signature',
        forbidden_substrings: ['INTERNAL_VERIFY_LEAK', 'sk_live_secret_123']
      )
    ensure
      singleton.remove_method(:verify_webhook!)
      singleton.alias_method(:verify_webhook!, :__paymos_orig_verify_webhook_bang)
      singleton.remove_method(:__paymos_orig_verify_webhook_bang)
    end

    # 6. Downstream Redmine::Hook exception -> 500 webhook_handler_error with zero exception leakage
    valid_sig = RedminePaymos::Client.sign_webhook(raw_body: raw_body, timestamp: now, secret: secret)
    hook_singleton = Redmine::Hook.singleton_class
    hook_singleton.alias_method(:__paymos_orig_call_hook, :call_hook)
    begin
      hook_singleton.remove_method(:call_hook)
      hook_singleton.define_method(:call_hook) do |*_args, **_kwargs|
        raise RuntimeError, 'PG::ConnectionBad password=LEAK_DB_SECRET_42'
      end

      err_ctrl = PaymosWebhooksController.new
      err_ctrl.request = StubRequest.new(raw_body, { 'X-Webhook-Signature' => valid_sig })
      err_ctrl.receive
      assert_problem_response(
        err_ctrl,
        expected_status: 500,
        expected_title: 'Internal Server Error',
        expected_code: 'webhook_handler_error',
        forbidden_substrings: ['PG::ConnectionBad', 'LEAK_DB_SECRET_42', 'password=']
      )
    ensure
      hook_singleton.remove_method(:call_hook)
      hook_singleton.alias_method(:call_hook, :__paymos_orig_call_hook)
      hook_singleton.remove_method(:__paymos_orig_call_hook)
    end
  end

  def test_invoice_controller_rfc9457_problem_details_and_zero_leakage
    ensure_controllers_loaded!

    project = Struct.new(:identifier).new('billing')

    with_current_user(StubUser.new(42, false, false)) do
      # 1. ArgumentError (client-side validation) -> 422 invalid_invoice_request without leaking e.message
      arg_client = Object.new
      arg_client.define_singleton_method(:create_invoice) do |**_kwargs|
        raise ArgumentError, 'LEAK_ARG_SECRET_11 internal stack detail'
      end
      arg_ctrl = PaymosInvoicesController.new
      arg_ctrl.instance_variable_set(:@project, project)
      arg_ctrl.params = { amount: '25.00', currency: 'USD', external_order_id: 'ord-arg' }
      arg_ctrl.format_mode = :json
      arg_ctrl.define_singleton_method(:build_client) { arg_client }
      arg_ctrl.create
      assert_problem_response(
        arg_ctrl,
        expected_status: 422,
        expected_title: 'Unprocessable Entity',
        expected_code: 'invalid_invoice_request',
        forbidden_substrings: ['LEAK_ARG_SECRET_11', 'internal stack detail']
      )

      # 2. ConfigurationError -> 500 paymos_not_configured without leaking e.message
      cfg_ctrl = PaymosInvoicesController.new
      cfg_ctrl.instance_variable_set(:@project, project)
      cfg_ctrl.params = { amount: '25.00', currency: 'USD', external_order_id: 'ord-cfg' }
      cfg_ctrl.format_mode = :json
      cfg_ctrl.define_singleton_method(:build_client) do
        raise RedminePaymos::ConfigurationError, 'LEAK_CFG_sk_live_secret_22'
      end
      cfg_ctrl.create
      assert_problem_response(
        cfg_ctrl,
        expected_status: 500,
        expected_title: 'Internal Server Error',
        expected_code: 'paymos_not_configured',
        forbidden_substrings: ['LEAK_CFG_sk_live_secret_22', 'api_secret']
      )

      # 3. Upstream 409 ApiError -> 409 upstream_conflict without leaking raw upstream detail/body
      api_409_client = Object.new
      api_409_client.define_singleton_method(:create_invoice) do |**_kwargs|
        raise RedminePaymos.api_error(
          409,
          JSON.generate({
            'type' => 'about:blank',
            'title' => 'Conflict',
            'status' => 409,
            'detail' => 'LEAK_UPSTREAM_409_SECRET',
            'code' => 'conflict'
          })
        )
      end
      api_409_ctrl = PaymosInvoicesController.new
      api_409_ctrl.instance_variable_set(:@project, project)
      api_409_ctrl.params = { amount: '25.00', currency: 'USD', external_order_id: 'ord-409' }
      api_409_ctrl.format_mode = :json
      api_409_ctrl.define_singleton_method(:build_client) { api_409_client }
      api_409_ctrl.create
      assert_problem_response(
        api_409_ctrl,
        expected_status: 409,
        expected_title: 'Conflict',
        expected_code: 'upstream_conflict',
        forbidden_substrings: ['LEAK_UPSTREAM_409_SECRET']
      )

      # 4. Upstream 503 HTML ApiError -> 502 upstream_error without leaking raw HTML/stacktrace
      api_503_client = Object.new
      api_503_client.define_singleton_method(:create_invoice) do |**_kwargs|
        raise RedminePaymos.api_error(503, '<html>LEAK_HTML_STACKTRACE_503</html>')
      end
      api_503_ctrl = PaymosInvoicesController.new
      api_503_ctrl.instance_variable_set(:@project, project)
      api_503_ctrl.params = { amount: '25.00', currency: 'USD', external_order_id: 'ord-503' }
      api_503_ctrl.format_mode = :json
      api_503_ctrl.define_singleton_method(:build_client) { api_503_client }
      api_503_ctrl.create
      assert_problem_response(
        api_503_ctrl,
        expected_status: 502,
        expected_title: 'Bad Gateway',
        expected_code: 'upstream_error',
        forbidden_substrings: ['LEAK_HTML_STACKTRACE_503', '<html>']
      )

      # 5. Transport/network RedminePaymos::Error -> 502 upstream_error without leaking socket message
      net_client = Object.new
      net_client.define_singleton_method(:create_invoice) do |**_kwargs|
        raise RedminePaymos::Error, 'Paymos request failed: getaddrinfo LEAK_INTERNAL_HOST_99'
      end
      net_ctrl = PaymosInvoicesController.new
      net_ctrl.instance_variable_set(:@project, project)
      net_ctrl.params = { amount: '25.00', currency: 'USD', external_order_id: 'ord-net' }
      net_ctrl.format_mode = :json
      net_ctrl.define_singleton_method(:build_client) { net_client }
      net_ctrl.create
      assert_problem_response(
        net_ctrl,
        expected_status: 502,
        expected_title: 'Bad Gateway',
        expected_code: 'upstream_error',
        forbidden_substrings: ['LEAK_INTERNAL_HOST_99', 'getaddrinfo']
      )

      # 6. HTML format on transport error -> safe redirect flash without leaking internal exception
      html_err_ctrl = PaymosInvoicesController.new
      html_err_ctrl.instance_variable_set(:@project, project)
      html_err_ctrl.params = { amount: '25.00', currency: 'USD', external_order_id: 'ord-html-net' }
      html_err_ctrl.format_mode = :html
      html_err_ctrl.define_singleton_method(:build_client) { net_client }
      html_err_ctrl.create
      assert_equal '/projects/billing', html_err_ctrl.redirected[:url]
      refute_includes html_err_ctrl.flash[:error].to_s, 'LEAK_INTERNAL_HOST_99'
      refute_includes html_err_ctrl.flash[:error].to_s, 'getaddrinfo'
    end
  end

  def test_rejects_dot_segment_resource_ids_before_http
    requests = []
    client = RedminePaymos::Client.new(
      api_key: 'pk_test_key',
      api_secret: 'sk_test_secret',
      transport: lambda { |*args|
        requests << args
        raise 'unexpected HTTP request'
      }
    )

    assert_equal 'a%2Fb', RedminePaymos::Client.path_segment('a/b')

    ['.', '..', ' . ', ' .. ', "\t..\n"].each do |bad_id|
      assert_raises(ArgumentError) { RedminePaymos::Client.path_segment(bad_id) }
      assert_raises(ArgumentError) { client.get_invoice(bad_id) }
      assert_raises(ArgumentError) { client.cancel_invoice(bad_id, reason: 'x') }
    end
    assert_empty requests
  end

  def test_invoice_controller_checkout_payment_url_allowlist
    ensure_controllers_loaded!

    project = Struct.new(:identifier).new('billing')

    with_current_user(StubUser.new(42, false, false)) do
      [
        'https://checkout.paymos.io/invoice/inv_1',
        'https://pay.paymos.io/i/inv_1',
        'https://pay.paymos.io/i/inv_1?lang=en',
        'https://pay.paymos.io:443/i/inv_1'
      ].each do |allowed_url|
        fake_client = Object.new
        fake_client.define_singleton_method(:create_invoice) do |**_kwargs|
          { 'invoice_id' => 'inv_ok', 'payment_url' => allowed_url }
        end

        ctrl = PaymosInvoicesController.new
        ctrl.instance_variable_set(:@project, project)
        ctrl.params = { amount: '25.00', currency: 'USD', external_order_id: 'ord-ok' }
        ctrl.format_mode = :html
        ctrl.define_singleton_method(:build_client) { fake_client }
        ctrl.create
        assert_equal allowed_url, ctrl.redirected[:url], "expected #{allowed_url} to be allowed"
        assert_equal true, ctrl.redirected[:opts][:allow_other_host]
      end

      [
        'https://evil.example/pay',
        'https://evil.paymos.io/i/inv_1',
        'https://pay.paymos.io.evil.com/i/inv_1',
        'https://pay.paymos.io./i/inv_1',
        'https://pay.paymos.io:8443/i/inv_1',
        'https://pay.paymos.io:0443/i/inv_1',
        'https://user:pass@pay.paymos.io/i/inv_1',
        'https://pay.paymos.io@evil.example/i/inv_1',
        'http://pay.paymos.io/i/inv_1',
        'javascript:alert(1)',
        "https://pay.paymos.io/i/inv_1\r\n",
        'https://pay.paymos.io\\evil.example/i/inv_1',
        ' https://pay.paymos.io/i/inv_1'
      ].each do |bad_url|
        fake_client = Object.new
        fake_client.define_singleton_method(:create_invoice) do |**_kwargs|
          { 'invoice_id' => 'inv_bad', 'payment_url' => bad_url }
        end

        ctrl = PaymosInvoicesController.new
        ctrl.instance_variable_set(:@project, project)
        ctrl.params = { amount: '25.00', currency: 'USD', external_order_id: 'ord-bad' }
        ctrl.format_mode = :html
        ctrl.define_singleton_method(:build_client) { fake_client }
        ctrl.create
        assert_equal '/projects/billing', ctrl.redirected[:url], "expected #{bad_url.inspect} to be rejected"
        refute_empty ctrl.flash[:error].to_s
      end
    end
  end

  def test_invoice_controller_auth_ownership_and_parameter_locks
    ensure_controllers_loaded!

    project = Struct.new(:identifier).new('billing')
    prev_settings = Setting.plugin_redmine_paymos
    Setting.plugin_redmine_paymos = {
      'api_key' => 'pk_test_key',
      'api_secret' => 'sk_test_secret',
      'project_id' => 'prj_1',
      'default_currency' => 'USD',
      'customer_fee_percent' => '12'
    }

    calls = []
    fake_client = Object.new
    fake_client.define_singleton_method(:create_invoice) do |**kwargs|
      calls << kwargs
      { 'invoice_id' => 'inv_sec_1', 'status' => 'awaiting_client', 'payment_url' => 'https://pay.paymos.io/i/inv_sec_1' }
    end

    # 1. Missing, anonymous, blank-id, or zero-id User.current -> 401 authentication_required
    [
      nil,
      StubUser.new(nil, false, true),
      StubUser.new(0, false, true),
      StubUser.new(nil, false, false),
      StubUser.new('   ', false, false),
      StubUser.new(0, false, false)
    ].each do |unauth_actor|
      with_current_user(unauth_actor) do
        ctrl = PaymosInvoicesController.new
        ctrl.instance_variable_set(:@project, project)
        ctrl.params = { amount: '25.00', currency: 'USD', external_order_id: 'ord-anon' }
        ctrl.format_mode = :json
        ctrl.define_singleton_method(:build_client) { fake_client }
        ctrl.create
        assert_problem_response(
          ctrl,
          expected_status: 401,
          expected_title: 'Unauthorized',
          expected_code: 'authentication_required'
        )
      end
    end

    # 2. Missing ::User constant must fail closed with 401 (never NameError)
    saved_user_const = Object.send(:remove_const, :User)
    begin
      no_user_ctrl = PaymosInvoicesController.new
      no_user_ctrl.instance_variable_set(:@project, project)
      no_user_ctrl.params = { amount: '25.00', currency: 'USD', external_order_id: 'ord-no-const' }
      no_user_ctrl.format_mode = :json
      no_user_ctrl.define_singleton_method(:build_client) { fake_client }
      no_user_ctrl.create
      assert_problem_response(
        no_user_ctrl,
        expected_status: 401,
        expected_title: 'Unauthorized',
        expected_code: 'authentication_required'
      )
    ensure
      Object.const_set(:User, saved_user_const)
    end

    # 3. Non-admin spoofing client_id -> 403 forbidden_client_id
    with_current_user(StubUser.new(42, false, false)) do
      spoof_client_ctrl = PaymosInvoicesController.new
      spoof_client_ctrl.instance_variable_set(:@project, project)
      spoof_client_ctrl.params = { amount: '25.00', currency: 'USD', external_order_id: 'ord-1', client_id: '99' }
      spoof_client_ctrl.format_mode = :json
      spoof_client_ctrl.define_singleton_method(:build_client) { fake_client }
      spoof_client_ctrl.create
      assert_problem_response(
        spoof_client_ctrl,
        expected_status: 403,
        expected_title: 'Forbidden',
        expected_code: 'forbidden_client_id'
      )

      # 4. Non-admin supplying customer_fee_percent (even 0) -> 403 forbidden_customer_fee_percent
      [0, '0', '5'].each do |fee_override|
        spoof_fee_ctrl = PaymosInvoicesController.new
        spoof_fee_ctrl.instance_variable_set(:@project, project)
        spoof_fee_ctrl.params = {
          amount: '25.00',
          currency: 'USD',
          external_order_id: 'ord-fee',
          customer_fee_percent: fee_override
        }
        spoof_fee_ctrl.format_mode = :json
        spoof_fee_ctrl.define_singleton_method(:build_client) { fake_client }
        spoof_fee_ctrl.create
        assert_problem_response(
          spoof_fee_ctrl,
          expected_status: 403,
          expected_title: 'Forbidden',
          expected_code: 'forbidden_customer_fee_percent'
        )
      end

      assert_empty calls, 'rejected requests must not invoke Paymos client'

      # 5. Non-admin valid request binds client_id, uses plugin_settings customer_fee_percent, and scopes external_order_id
      ok_ctrl = PaymosInvoicesController.new
      ok_ctrl.instance_variable_set(:@project, project)
      ok_ctrl.params = { amount: '25.00', currency: 'USD', external_order_id: 'rm-101' }
      ok_ctrl.format_mode = :json
      ok_ctrl.define_singleton_method(:build_client) { fake_client }
      ok_ctrl.create
      assert_equal :created, ok_ctrl.rendered[:status]
      assert_equal '42', calls[0][:client_id]
      assert_equal 12, calls[0][:customer_fee_percent]
      assert_equal 'redmine-billing-rm-101', calls[0][:external_order_id]

      # 6. Non-admin matching client_id and already-prefixed external_order_id (no double prefix)
      prefixed_ctrl = PaymosInvoicesController.new
      prefixed_ctrl.instance_variable_set(:@project, project)
      prefixed_ctrl.params = {
        amount: '15.00',
        currency: 'USD',
        client_id: '42',
        external_order_id: 'redmine-billing-already'
      }
      prefixed_ctrl.format_mode = :json
      prefixed_ctrl.define_singleton_method(:build_client) { fake_client }
      prefixed_ctrl.create
      assert_equal :created, prefixed_ctrl.rendered[:status]
      assert_equal '42', calls[1][:client_id]
      assert_equal 'redmine-billing-already', calls[1][:external_order_id]

      # 7. Long external_order_id is project-prefixed and clamped to 128 chars
      long_ctrl = PaymosInvoicesController.new
      long_ctrl.instance_variable_set(:@project, project)
      long_ctrl.params = { amount: '15.00', currency: 'USD', external_order_id: 'x' * 130 }
      long_ctrl.format_mode = :json
      long_ctrl.define_singleton_method(:build_client) { fake_client }
      long_ctrl.create
      assert_equal :created, long_ctrl.rendered[:status]
      assert calls[2][:external_order_id].start_with?('redmine-billing-')
      assert_equal 128, calls[2][:external_order_id].length
    end

    # 8. Admin retains full override capability
    with_current_user(StubUser.new(1, true, false)) do
      admin_ctrl = PaymosInvoicesController.new
      admin_ctrl.instance_variable_set(:@project, project)
      admin_ctrl.params = {
        amount: '50.00',
        currency: 'USD',
        client_id: 'external-cust-7',
        customer_fee_percent: '25',
        external_order_id: 'admin-custom-order'
      }
      admin_ctrl.format_mode = :json
      admin_ctrl.define_singleton_method(:build_client) { fake_client }
      admin_ctrl.create
      assert_equal :created, admin_ctrl.rendered[:status]
      assert_equal 'external-cust-7', calls[3][:client_id]
      assert_equal 25, calls[3][:customer_fee_percent]
      assert_equal 'admin-custom-order', calls[3][:external_order_id]
    end
  ensure
    Setting.plugin_redmine_paymos = prev_settings if defined?(::Setting)
  end

  def test_webhook_environment_parity_and_client_prefix_guard
    ensure_controllers_loaded!

    # Client.new rejects conflicting api_key vs whsec_live_/whsec_test_
    assert_raises(RedminePaymos::ConfigurationError) do
      RedminePaymos::Client.new(
        api_key: 'pk_live_123',
        api_secret: 'sk_live_456',
        webhook_secret: 'whsec_test_789'
      )
    end
    assert_raises(RedminePaymos::ConfigurationError) do
      RedminePaymos::Client.new(
        api_key: 'pk_test_123',
        api_secret: 'sk_test_456',
        webhook_secret: 'whsec_live_789'
      )
    end

    now = Time.now.to_i

    # 1. Live api_key + whsec_live_ + is_test: false -> 200 & hook called
    live_secret = 'whsec_live_prod_secret'
    live_body = '{"event_id":"evt_live_ok","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":false}}'
    Setting.plugin_redmine_paymos = { 'api_key' => 'pk_live_prod', 'webhook_secret' => live_secret }
    Redmine::Hook.calls.clear

    ctrl_ok = PaymosWebhooksController.new
    ctrl_ok.request = StubRequest.new(
      live_body,
      { 'X-Webhook-Signature' => RedminePaymos::Client.sign_webhook(raw_body: live_body, timestamp: now, secret: live_secret) }
    )
    ctrl_ok.receive
    assert_equal :ok, ctrl_ok.rendered[:status]
    assert_equal 1, Redmine::Hook.calls.length

    # 2. Sandbox webhook (is_test: true) against Live credentials -> 403 environment_mismatch before hook
    sandbox_body = '{"event_id":"evt_sandbox_attack","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":true}}'
    Redmine::Hook.calls.clear
    ctrl_mismatch = PaymosWebhooksController.new
    ctrl_mismatch.request = StubRequest.new(
      sandbox_body,
      { 'X-Webhook-Signature' => RedminePaymos::Client.sign_webhook(raw_body: sandbox_body, timestamp: now, secret: live_secret) }
    )
    ctrl_mismatch.receive
    assert_problem_response(
      ctrl_mismatch,
      expected_status: 403,
      expected_title: 'Forbidden',
      expected_code: 'environment_mismatch',
      forbidden_substrings: [live_secret, 'pk_live_prod']
    )
    assert_empty Redmine::Hook.calls

    # 3. Conflicting api_key (pk_live_) vs webhook_secret (whsec_test_) -> 403 regardless of is_test value
    test_secret = 'whsec_test_conflict_secret'
    Setting.plugin_redmine_paymos = { 'api_key' => 'pk_live_prod', 'webhook_secret' => test_secret }
    [live_body, sandbox_body].each do |candidate_body|
      Redmine::Hook.calls.clear
      ctrl_conflict = PaymosWebhooksController.new
      ctrl_conflict.request = StubRequest.new(
        candidate_body,
        { 'X-Webhook-Signature' => RedminePaymos::Client.sign_webhook(raw_body: candidate_body, timestamp: now, secret: test_secret) }
      )
      ctrl_conflict.receive
      assert_problem_response(
        ctrl_conflict,
        expected_status: 403,
        expected_title: 'Forbidden',
        expected_code: 'environment_mismatch',
        forbidden_substrings: [test_secret, 'pk_live_prod']
      )
      assert_empty Redmine::Hook.calls
    end

    # 4. Missing, null, string, integer, or non-object data.is_test -> 403 environment_mismatch before hook
    Setting.plugin_redmine_paymos = { 'api_key' => 'pk_test_key', 'webhook_secret' => test_secret }
    [
      '{"event_id":"evt_missing","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}',
      '{"event_id":"evt_null","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":null}}',
      '{"event_id":"evt_str_true","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":"true"}}',
      '{"event_id":"evt_str_false","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":"false"}}',
      '{"event_id":"evt_int_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":1}}',
      '{"event_id":"evt_int_0","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","is_test":0}}',
      '{"event_id":"evt_no_data","event_type":"invoice.paid","version":1,"occurred_at":1700000000}'
    ].each do |bad_env_body|
      Redmine::Hook.calls.clear
      ctrl_bad = PaymosWebhooksController.new
      ctrl_bad.request = StubRequest.new(
        bad_env_body,
        { 'X-Webhook-Signature' => RedminePaymos::Client.sign_webhook(raw_body: bad_env_body, timestamp: now, secret: test_secret) }
      )
      ctrl_bad.receive
      assert_problem_response(
        ctrl_bad,
        expected_status: 403,
        expected_title: 'Forbidden',
        expected_code: 'environment_mismatch'
      )
      assert_empty Redmine::Hook.calls
    end

    # 5. Live api_key + generic unprefixed whsec_* enforces live environment
    generic_secret = 'whsec_generic_unprefixed'
    Setting.plugin_redmine_paymos = { 'api_key' => 'pk_live_prod', 'webhook_secret' => generic_secret }
    Redmine::Hook.calls.clear
    ctrl_gen_reject = PaymosWebhooksController.new
    ctrl_gen_reject.request = StubRequest.new(
      sandbox_body,
      { 'X-Webhook-Signature' => RedminePaymos::Client.sign_webhook(raw_body: sandbox_body, timestamp: now, secret: generic_secret) }
    )
    ctrl_gen_reject.receive
    assert_problem_response(
      ctrl_gen_reject,
      expected_status: 403,
      expected_title: 'Forbidden',
      expected_code: 'environment_mismatch'
    )
    assert_empty Redmine::Hook.calls

    ctrl_gen_ok = PaymosWebhooksController.new
    ctrl_gen_ok.request = StubRequest.new(
      live_body,
      { 'X-Webhook-Signature' => RedminePaymos::Client.sign_webhook(raw_body: live_body, timestamp: now, secret: generic_secret) }
    )
    ctrl_gen_ok.receive
    assert_equal :ok, ctrl_gen_ok.rendered[:status]
    assert_equal 1, Redmine::Hook.calls.length

    # 6. Generic unprefixed whsec_* with no api_key remains backwards compatible
    no_is_test_body = '{"event_id":"evt_compat","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    Setting.plugin_redmine_paymos = { 'webhook_secret' => generic_secret }
    Redmine::Hook.calls.clear
    ctrl_compat = PaymosWebhooksController.new
    ctrl_compat.request = StubRequest.new(
      no_is_test_body,
      { 'X-Webhook-Signature' => RedminePaymos::Client.sign_webhook(raw_body: no_is_test_body, timestamp: now, secret: generic_secret) }
    )
    ctrl_compat.receive
    assert_equal :ok, ctrl_compat.rendered[:status]
    assert_equal 1, Redmine::Hook.calls.length
  end

  def teardown
    ::User.current = nil if defined?(::User) && ::User.respond_to?(:current=)
    super
  end

  private

  StubRequest = Struct.new(:raw_post, :headers)
  StubResponse = Struct.new(:headers)
  StubUser = Struct.new(:id, :admin, :anonymous) do
    def admin?
      !!admin
    end

    def anonymous?
      !!anonymous
    end
  end

  def with_current_user(user)
    prev = ::User.current
    ::User.current = user
    yield
  ensure
    ::User.current = prev
  end

  def assert_problem_response(ctrl, expected_status:, expected_title:, expected_code:, expected_detail: nil, forbidden_substrings: [])
    rendered = ctrl.rendered
    refute_nil rendered, 'expected controller to render a ProblemDetails response'
    assert_equal expected_status, rendered[:status]
    assert_equal 'application/problem+json; charset=utf-8', rendered[:content_type]
    assert_equal 'nosniff', ctrl.response.headers['X-Content-Type-Options']
    assert_equal 'no-store', ctrl.response.headers['Cache-Control']

    raw_json = JSON.generate(rendered[:json])
    parsed = JSON.parse(raw_json)
    assert_equal %w[code detail status title type], parsed.keys.sort
    refute parsed.key?('error'), 'RFC 9457 ProblemDetails must not include legacy "error" key'
    assert_equal "https://paymos.io/docs/errors/codes##{expected_code}", parsed['type']
    assert_equal expected_title, parsed['title']
    assert_equal expected_status, parsed['status']
    assert_kind_of Integer, parsed['status']
    assert_equal expected_code, parsed['code']
    assert_kind_of String, parsed['detail']
    refute_empty parsed['detail'].strip
    assert_equal expected_detail, parsed['detail'] unless expected_detail.nil?

    forbidden_substrings.each do |secret|
      refute_includes raw_json, secret, "HTTP error body must not leak #{secret.inspect}"
    end
  end

  def ensure_controllers_loaded!
    ensure_controller_stubs!
    require File.join(PLUGIN_ROOT, 'app/controllers/paymos_webhooks_controller.rb')
    require File.join(PLUGIN_ROOT, 'app/controllers/paymos_invoices_controller.rb')
  end

  def ensure_controller_stubs!
    unless defined?(::ApplicationController)
      Object.const_set(:ApplicationController, Class.new do
        attr_accessor :request, :params, :format_mode
        attr_reader :response, :rendered, :redirected, :flash, :core_render_error_arg

        def self.skipped_actions
          @skipped_actions ||= []
        end

        def self.before_actions
          @before_actions ||= []
        end

        def self.skip_before_action(filter, **opts)
          skipped_actions << { filter: filter, opts: opts }
        end

        def self.before_action(filter, **_opts)
          before_actions << filter
        end

        def self.accept_api_auth(*_actions); end

        def initialize
          @response = StubResponse.new({})
          @flash = {}
          @params = {}
          @format_mode = :json
        end

        def render(**opts)
          @rendered = opts
        end

        def render_error(arg)
          @core_render_error_arg = arg
        end

        def redirect_to(url, **opts)
          @redirected = { url: url, opts: opts }
        end

        def project_path(project)
          "/projects/#{project.identifier}"
        end

        def respond_to
          responder = Object.new
          mode = @format_mode
          responder.define_singleton_method(:json) { |&blk| blk.call if mode == :json }
          responder.define_singleton_method(:html) { |&blk| blk.call if mode == :html }
          yield responder
        end
      end)
    end

    unless defined?(::Setting)
      Object.const_set(:Setting, Class.new do
        class << self
          attr_accessor :plugin_redmine_paymos
        end
      end)
    end

    unless defined?(::User)
      Object.const_set(:User, Class.new do
        class << self
          attr_accessor :current
        end
      end)
    end

    unless defined?(::Redmine)
      Object.const_set(:Redmine, Module.new)
    end

    return if defined?(::Redmine::Hook)

    ::Redmine.const_set(:Hook, Class.new do
      def self.calls
        @calls ||= []
      end

      def self.call_hook(hook, context = {})
        calls << { hook: hook, context: context }
      end
    end)
  end
end
