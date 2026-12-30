# frozen_string_literal: true

require 'base64'
require 'digest'
require 'ipaddr'
require 'json'
require 'net/http'
require 'openssl'
require 'time'
require 'timeout'
require 'uri'

require_relative '../redmine_paymos' unless defined?(RedminePaymos::VERSION)

module RedminePaymos
  class Client
    DEFAULT_BASE_URL = RedminePaymos::DEFAULT_BASE_URL
    DEFAULT_WEBHOOK_TOLERANCE = 300
    SAFE_METHODS = %w[GET HEAD OPTIONS].freeze
    REFUND_MODES = %w[full overpayment].freeze
    SUPPORTED_CRYPTO_ASSETS = %w[USDT USDC USD1 DAI XAUT].freeze
    LOOPBACK_HOSTS = %w[localhost 127.0.0.1 ::1].freeze
    BLOCKED_HOSTS = %w[localhost ip6-localhost ip6-loopback metadata.google.internal].freeze
    BLOCKED_HOST_SUFFIXES = %w[.localhost .local .internal .localdomain .home.arpa .lan .arpa].freeze

    attr_reader :base_url, :project_id

    def self.from_settings(settings = nil, **overrides)
      raw = settings
      raw = Setting.plugin_redmine_paymos if raw.nil? && defined?(Setting) && Setting.respond_to?(:plugin_redmine_paymos)
      cfg = raw.is_a?(Hash) ? raw : {}

      base_url = cfg['base_url'].to_s.strip
      base_url = DEFAULT_BASE_URL if base_url.empty?

      new(
        api_key: overrides.fetch(:api_key, cfg['api_key'].to_s.strip),
        api_secret: overrides.fetch(:api_secret, cfg['api_secret'].to_s.strip),
        base_url: overrides.fetch(:base_url, base_url),
        project_id: overrides.fetch(:project_id, cfg['project_id'].to_s.strip),
        webhook_secret: overrides.fetch(:webhook_secret, cfg['webhook_secret'].to_s.strip),
        **overrides.reject { |k, _| %i[api_key api_secret base_url project_id webhook_secret].include?(k) }
      )
    end

    def self.body_hash(body)
      return '' if body.nil?

      raw = body.to_s
      return '' if raw.empty?

      bytes = raw.encoding == Encoding::BINARY ? raw : raw.encode(Encoding::UTF_8)
      Digest::SHA256.hexdigest(bytes)
    end

    def self.string_to_sign(timestamp, method, path, query = '', body = '')
      [timestamp.to_s, method.to_s.upcase, path.to_s, query.to_s, body_hash(body)].join("\n")
    end

    def self.sign(secret, value)
      Base64.strict_encode64(OpenSSL::HMAC.digest('SHA256', secret.to_s, value.to_s))
    end

    def self.authorization(api_key, api_secret, timestamp, method, path, query = '', body = '')
      signature = sign(api_secret, string_to_sign(timestamp, method, path, query, body))
      "HMAC-SHA256 #{api_key}:#{signature}"
    end

    def self.percent_encode(value)
      value.to_s.encode(Encoding::UTF_8).bytes.map do |byte|
        char = byte.chr
        char.match?(/[A-Za-z0-9._~-]/) ? char : format('%%%02X', byte)
      end.join
    end

    def self.path_segment(value)
      raise ArgumentError, 'Resource ID is required' unless value.is_a?(String) && !value.strip.empty?
      raise ArgumentError, 'Resource ID must not be a dot path segment' if %w[. ..].include?(value.strip)

      percent_encode(value)
    end

    def self.build_query(params)
      return '' if params.nil? || params.empty?

      parts = params.keys.sort_by(&:to_s).flat_map do |key|
        raw = params[key]
        next [] if raw.nil?

        values = raw.is_a?(Array) ? raw.sort_by(&:to_s) : [raw]
        raise ArgumentError, "Paymos query parameter cannot be empty: #{key}" if values.empty?

        values.map do |value|
          unless value.is_a?(String) || value.is_a?(Integer)
            raise ArgumentError, "Invalid Paymos query parameter: #{key}"
          end
          raise ArgumentError, "Invalid Paymos query parameter: #{key}" if value.to_s.empty?

          "#{percent_encode(key)}=#{percent_encode(value)}"
        end
      end

      parts.empty? ? '' : "?#{parts.join('&')}"
    end

    def self.sign_webhook(raw_body:, timestamp:, secret:)
      raise ArgumentError, 'Webhook secret must be a non-empty string' unless secret.is_a?(String) && !secret.strip.empty?
      raise ArgumentError, 'Raw webhook body must be a string' unless raw_body.is_a?(String)

      ts = Integer(timestamp)
      digest = OpenSSL::HMAC.hexdigest('SHA256', secret, "#{ts}.#{raw_body}")
      "t=#{ts},v1=#{digest}"
    end

    def self.verify_webhook(raw_body:, signature_header:, secret:, tolerance: DEFAULT_WEBHOOK_TOLERANCE, now: nil)
      verify_webhook!(
        raw_body: raw_body,
        signature_header: signature_header,
        secret: secret,
        tolerance: tolerance,
        now: now
      )
      true
    rescue SignatureMismatchError, TimestampSkewError
      false
    end

    def self.verify_webhook!(raw_body:, signature_header:, secret:, tolerance: DEFAULT_WEBHOOK_TOLERANCE, now: nil)
      raise ArgumentError, 'Webhook secret must be a non-empty string' unless secret.is_a?(String) && !secret.strip.empty?
      raise ArgumentError, 'Raw webhook body must be a string' unless raw_body.is_a?(String)
      raise ArgumentError, 'Webhook tolerance must be non-negative' unless tolerance.is_a?(Integer) && tolerance >= 0

      timestamp, signatures = parse_webhook_header(signature_header)
      current = now.nil? ? Time.now.to_i : Integer(now)
      if (current - timestamp).abs > tolerance
        raise TimestampSkewError, 'Webhook timestamp is outside the allowed tolerance'
      end

      expected = OpenSSL::HMAC.hexdigest('SHA256', secret, "#{timestamp}.#{raw_body}")
      valid = signatures.any? { |candidate| secure_compare(expected, candidate.downcase) }
      raise SignatureMismatchError, 'Webhook signature does not match payload' unless valid

      true
    end

    def self.parse_webhook_header(header)
      timestamp = nil
      signatures = []

      header.to_s.split(',').each do |part|
        key, value = part.strip.split('=', 2)
        if key == 't'
          unless timestamp.nil? && value&.match?(/\A\d+\z/)
            raise SignatureMismatchError, 'Webhook signature header is missing or malformed'
          end

          timestamp = value.to_i
        elsif key == 'v1' && !value.to_s.empty?
          signatures << value
        end
      end

      if timestamp.nil? || signatures.empty?
        raise SignatureMismatchError, 'Webhook signature header is missing or malformed'
      end

      [timestamp, signatures]
    end

    def self.secure_compare(expected, actual)
      a = expected.to_s.b
      b = actual.to_s.b
      return false unless a.bytesize == b.bytesize

      if OpenSSL.respond_to?(:fixed_length_secure_compare)
        OpenSSL.fixed_length_secure_compare(a, b)
      else
        fallback_secure_compare(a, b)
      end
    end

    def self.fallback_secure_compare(expected, actual)
      a = expected.to_s.b
      b = actual.to_s.b
      return false unless a.bytesize == b.bytesize

      diff = 0
      a.bytes.zip(b.bytes) { |x, y| diff |= (x ^ y) }
      diff.zero?
    end

    def self.environment_from_api_key(api_key)
      return nil unless api_key.is_a?(String)

      trimmed = api_key.strip
      return false if trimmed.start_with?('pk_live_', 'rk_live_')
      return true if trimmed.start_with?('pk_test_', 'rk_test_')

      nil
    end

    def self.environment_from_webhook_secret(secret)
      return nil unless secret.is_a?(String)

      trimmed = secret.strip
      return false if trimmed.start_with?('whsec_live_')
      return true if trimmed.start_with?('whsec_test_')

      nil
    end

    def self.resolve_expected_webhook_is_test(api_key: nil, webhook_secret: nil)
      key_is_test = environment_from_api_key(api_key)
      secret_is_test = environment_from_webhook_secret(webhook_secret)

      if !key_is_test.nil? && !secret_is_test.nil? && key_is_test != secret_is_test
        return { ok: false, expected_is_test: nil, reason: :credential_mismatch }
      end

      expected = key_is_test.nil? ? secret_is_test : key_is_test
      { ok: true, expected_is_test: expected, reason: nil }
    end

    def self.webhook_environment_matches?(event, api_key: nil, webhook_secret: nil)
      resolved = resolve_expected_webhook_is_test(api_key: api_key, webhook_secret: webhook_secret)
      return false unless resolved[:ok]

      expected = resolved[:expected_is_test]
      return true if expected.nil?

      return false unless event.is_a?(Hash)

      data = event['data']
      return false unless data.is_a?(Hash) && data.key?('is_test')

      raw_is_test = data['is_test']
      return false unless raw_is_test.equal?(true) || raw_is_test.equal?(false)

      raw_is_test.equal?(expected)
    end

    def initialize(api_key:, api_secret:, base_url: DEFAULT_BASE_URL, project_id: nil,
                   webhook_secret: nil, timeout: 30, max_retries: 2, base_delay: 0.150,
                   allow_loopback_http: false, transport: nil, clock: -> { Time.now.to_i },
                   sleeper: ->(seconds) { sleep(seconds) }, random: Random.new)
      if api_key.to_s.strip.empty? || api_secret.to_s.strip.empty?
        raise ConfigurationError, 'api_key and api_secret are required'
      end
      unless timeout.is_a?(Numeric) && timeout.positive? &&
             max_retries.is_a?(Integer) && max_retries >= 0 &&
             base_delay.is_a?(Numeric) && base_delay >= 0
        raise ConfigurationError, 'timeout, max_retries, and base_delay are invalid'
      end
      unless allow_loopback_http.equal?(true) || allow_loopback_http.equal?(false)
        raise ConfigurationError, 'allow_loopback_http must be a boolean'
      end

      clean_api_key = api_key.to_s.strip
      clean_webhook_secret = webhook_secret.to_s.strip.empty? ? nil : webhook_secret.to_s.strip
      env_resolution = self.class.resolve_expected_webhook_is_test(
        api_key: clean_api_key,
        webhook_secret: clean_webhook_secret
      )
      unless env_resolution[:ok]
        raise ConfigurationError, 'webhook_secret environment prefix conflicts with api_key environment'
      end

      normalized_base_url = validate_base_url(base_url, allow_loopback_http: allow_loopback_http)

      @api_key = clean_api_key
      @api_secret = api_secret.to_s.strip
      @base_url = normalized_base_url
      @project_id = project_id.to_s.strip.empty? ? nil : project_id.to_s.strip
      @webhook_secret = clean_webhook_secret
      @timeout = timeout
      @max_retries = max_retries
      @base_delay = base_delay
      @transport = transport || method(:default_transport)
      @clock = clock
      @sleeper = sleeper
      @random = random
    end

    def sign_request(method:, path:, query: '', body: '', timestamp: nil)
      ts = (timestamp.nil? ? @clock.call.to_i : Integer(timestamp)).to_s
      {
        'Authorization' => self.class.authorization(@api_key, @api_secret, ts, method, path, query, body),
        'X-Request-Timestamp' => ts
      }
    end

    def create_invoice(amount:, currency:, external_order_id:, project_id: nil, network: nil,
                       customer_fee_percent: nil, client_id: nil, products: nil)
      resolved_project_id = project_id.to_s.strip.empty? ? @project_id : project_id
      required_strings(
        project_id: resolved_project_id,
        amount: amount,
        currency: currency,
        external_order_id: external_order_id
      )

      if !customer_fee_percent.nil? &&
         !(customer_fee_percent.is_a?(Integer) && customer_fee_percent.between?(0, 100))
        raise ArgumentError, 'customer_fee_percent must be an integer between 0 and 100'
      end

      normalized_currency = currency.to_s.strip.upcase
      normalized_network = network.to_s.strip.upcase
      normalized_client_id = client_id.to_s.strip

      payload = {
        project_id: resolved_project_id,
        amount: amount,
        currency: normalized_currency,
        external_order_id: external_order_id,
        customer_fee_percent: customer_fee_percent
      }.compact
      if !normalized_network.empty? && SUPPORTED_CRYPTO_ASSETS.include?(normalized_currency)
        payload[:network] = normalized_network
      end
      payload[:client_id] = normalized_client_id unless normalized_client_id.empty?
      payload[:products] = serialize_products(products) unless products.nil?

      request('POST', '/v1/invoices', payload: payload)
    end

    def get_invoice(invoice_id)
      request('GET', "/v1/invoices/#{self.class.path_segment(invoice_id)}")
    end

    def list_invoices(limit: nil, cursor: nil, status: nil, external_order_id: nil,
                      project_id: nil, created_from: nil, created_to: nil)
      filters = validate_list_filters({
        limit: limit,
        cursor: cursor,
        status: status,
        external_order_id: external_order_id,
        project_id: project_id,
        created_from: created_from,
        created_to: created_to
      }.compact)

      request('GET', '/v1/invoices', query: self.class.build_query(filters))
    end

    def cancel_invoice(invoice_id, reason:)
      validated_reason = validate_reason(reason)
      request('POST', "/v1/invoices/#{self.class.path_segment(invoice_id)}/cancel", payload: { reason: validated_reason })
    end

    def create_refund(invoice_id:, mode:, external_order_id:)
      required_strings(invoice_id: invoice_id, mode: mode, external_order_id: external_order_id)
      unless REFUND_MODES.include?(mode)
        raise ArgumentError, "Invalid refund mode: #{mode}. Expected 'full' or 'overpayment'"
      end

      request(
        'POST',
        '/v1/refunds',
        payload: {
          invoice_id: invoice_id,
          mode: mode,
          external_order_id: external_order_id
        }
      )
    end

    def sign_webhook(raw_body:, timestamp: nil, secret: nil)
      ts = timestamp.nil? ? @clock.call.to_i : timestamp
      self.class.sign_webhook(raw_body: raw_body, timestamp: ts, secret: secret || @webhook_secret)
    end

    def verify_webhook(raw_body:, signature_header:, secret: nil, tolerance: DEFAULT_WEBHOOK_TOLERANCE, now: nil)
      current = now.nil? ? @clock.call.to_i : now
      self.class.verify_webhook(
        raw_body: raw_body,
        signature_header: signature_header,
        secret: secret || @webhook_secret,
        tolerance: tolerance,
        now: current
      )
    end

    def verify_webhook!(raw_body:, signature_header:, secret: nil, tolerance: DEFAULT_WEBHOOK_TOLERANCE, now: nil)
      current = now.nil? ? @clock.call.to_i : now
      self.class.verify_webhook!(
        raw_body: raw_body,
        signature_header: signature_header,
        secret: secret || @webhook_secret,
        tolerance: tolerance,
        now: current
      )
    end

    def request(method, path, payload: nil, query: '')
      verb = method.to_s.upcase
      body = payload.nil? ? '' : JSON.generate(payload)
      attempts = 0

      loop do
        begin
          signed_headers = sign_request(method: verb, path: path, query: query, body: body)
          headers = signed_headers.merge(
            'Content-Type' => 'application/json',
            'Accept' => 'application/json',
            'User-Agent' => "paymos-redmine/#{VERSION}"
          )
          response = @transport.call(verb, "#{@base_url}#{path}#{query}", headers, body.empty? ? nil : body, @timeout)
        rescue IOError, SystemCallError, Timeout::Error, SocketError => e
          if attempts < @max_retries && SAFE_METHODS.include?(verb)
            wait_before_retry(attempts, nil)
            attempts += 1
            next
          end
          raise Error, "Paymos request failed: #{e.message}", cause: e
        end

        unless response.respond_to?(:status) && response.respond_to?(:body) && response.respond_to?(:headers)
          raise Error, 'Paymos transport returned an invalid response'
        end

        if attempts < @max_retries && retryable?(verb, response.status)
          wait_before_retry(attempts, lookup_header(response.headers, 'retry-after'))
          attempts += 1
          next
        end

        unless (200..299).cover?(response.status)
          raise RedminePaymos.api_error(response.status, response.body, response.headers)
        end
        raise Error, 'Paymos API returned an empty response' if response.body.to_s.empty?

        begin
          return JSON.parse(response.body)
        rescue JSON::ParserError => e
          raise Error, "Paymos API returned invalid JSON: #{e.message}"
        end
      end
    end

    private

    def validate_base_url(base_url, allow_loopback_http: false)
      raise ConfigurationError, 'base_url is required' unless base_url.is_a?(String)

      raw = base_url.strip
      raise ConfigurationError, 'base_url is required' if raw.empty?
      unless raw.ascii_only? && !raw.match?(/[\x00-\x1f\x7f\s\\?#]/)
        raise ConfigurationError, 'base_url contains disallowed characters'
      end

      raw_match = raw.match(%r{\A(https?)://([^/?#]*)(.*)\z}i)
      raise ConfigurationError, 'base_url must be an absolute origin without a path' if raw_match.nil?

      raw_scheme = raw_match[1].downcase
      raw_authority = raw_match[2]
      raw_path = raw_match[3]

      unless ['', '/'].include?(raw_path)
        raise ConfigurationError, 'base_url must be an absolute origin without a path'
      end
      if raw_authority.empty? || raw_authority.include?('@') || raw_authority.include?('%')
        raise ConfigurationError, 'base_url must not contain userinfo or percent-encoding in authority'
      end

      is_bracketed = raw_authority.start_with?('[')
      auth_match = if is_bracketed
                     raw_authority.match(/\A\[([^\[\]]+)\](?::(\d{1,5}))?\z/)
                   else
                     raw_authority.match(/\A([^:\[\]]+)(?::(\d{1,5}))?\z/)
                   end
      raise ConfigurationError, 'Invalid base_url authority' if auth_match.nil?

      raw_port = auth_match[2]
      if raw_port
        unless raw_port.match?(/\A[1-9]\d{0,4}\z/) && raw_port.to_i.between?(1, 65_535)
          raise ConfigurationError, 'Invalid base_url port'
        end
      end

      origin = URI.parse(raw)
      unless origin.is_a?(URI::HTTP) && origin.absolute? && origin.host &&
             origin.userinfo.nil? && origin.user.nil? && origin.password.nil? &&
             ['', '/'].include?(origin.path) && origin.query.nil? && origin.fragment.nil?
        raise ConfigurationError, 'base_url must be an absolute origin without a path'
      end

      normalized_host = origin.hostname.to_s.downcase
      raise ConfigurationError, 'Invalid base_url host' if normalized_host.empty? || normalized_host.include?('%')

      if raw_scheme == 'http'
        if allow_loopback_http.equal?(true) && LOOPBACK_HOSTS.include?(normalized_host)
          return raw.end_with?('/') ? raw[0...-1] : raw
        end
        raise ConfigurationError, 'base_url must use HTTPS (loopback HTTP requires allow_loopback_http: true)'
      end

      if is_bracketed || normalized_host.include?(':') || ip_literal_host?(normalized_host)
        raise ConfigurationError, 'base_url must not target IP address literals'
      end

      if normalized_host.start_with?('.') || normalized_host.end_with?('.') || normalized_host.include?('..')
        raise ConfigurationError, 'Invalid base_url hostname'
      end

      if BLOCKED_HOSTS.include?(normalized_host) ||
         BLOCKED_HOST_SUFFIXES.any? { |suffix| normalized_host.end_with?(suffix) }
        raise ConfigurationError, 'base_url must not target localhost or internal hostnames'
      end

      labels = normalized_host.split('.')
      if labels.length < 2 ||
         labels.any? { |label| !label.match?(/\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/) } ||
         !labels[-1].match?(/\A(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)\z/)
        raise ConfigurationError, 'base_url must use a valid public DNS hostname'
      end

      raw.end_with?('/') ? raw[0...-1] : raw
    rescue URI::InvalidURIError => e
      raise ConfigurationError, "Invalid base_url: #{e.message}"
    end

    def ip_literal_host?(host)
      return true if host.split('.').all? { |part| part.match?(/\A(?:0x[0-9a-f]+|[0-9]+)\z/i) }

      IPAddr.new(host)
      true
    rescue IPAddr::InvalidAddressError, IPAddr::AddressFamilyError
      false
    end

    def default_transport(method, url, headers, body, timeout)
      uri = URI(url)
      request_class = Net::HTTP.const_get(method.capitalize)
      http_request = request_class.new(uri)
      headers.each { |key, value| http_request[key] = value }
      http_request.body = body unless body.nil?

      options = {
        use_ssl: uri.scheme == 'https',
        open_timeout: timeout,
        read_timeout: timeout
      }
      options[:verify_mode] = OpenSSL::SSL::VERIFY_PEER if uri.scheme == 'https'

      http_response = Net::HTTP.start(uri.hostname, uri.port, **options) do |http|
        http.request(http_request)
      end

      Response.new(
        status: http_response.code.to_i,
        body: http_response.body.to_s,
        headers: http_response.to_hash.transform_values(&:first)
      )
    end

    def retryable?(verb, status)
      status == 429 || (status >= 500 && SAFE_METHODS.include?(verb))
    end

    def wait_before_retry(attempt, retry_after)
      delay = (@base_delay * (2**attempt)) + (@random.rand * @base_delay)
      parsed = parse_retry_after(retry_after)
      delay = [delay, parsed].max unless parsed.nil?
      @sleeper.call(delay)
    end

    def parse_retry_after(value)
      return nil if value.to_s.empty?
      return value.to_i if value.to_s.match?(/\A\d+\z/)

      [Time.httpdate(value.to_s).to_i - @clock.call.to_i, 0].max
    rescue ArgumentError
      nil
    end

    def lookup_header(headers, name)
      pair = headers.to_h.find { |key, _value| key.to_s.casecmp?(name) }
      pair&.last
    end

    def required_strings(**values)
      missing = values.select { |_key, value| !value.is_a?(String) || value.strip.empty? }.keys
      raise ArgumentError, "Required values are missing: #{missing.join(', ')}" unless missing.empty?
    end

    def validate_reason(reason)
      unless reason.is_a?(String) && reason.length.between?(1, 500) && !reason.strip.empty?
        raise ArgumentError, 'Cancellation reason must be a non-empty string between 1 and 500 characters'
      end

      reason
    end

    def validate_list_filters(filters)
      limit = filters[:limit]
      unless limit.nil? || (limit.is_a?(Integer) && limit.between?(1, 100))
        raise ArgumentError, 'limit must be an integer between 1 and 100'
      end
      raise ArgumentError, 'cursor cannot be empty' if filters.key?(:cursor) && filters[:cursor].to_s.empty?

      statuses = filters[:status]
      if statuses.is_a?(Array) && (statuses.empty? || statuses.uniq.length != statuses.length)
        raise ArgumentError, 'status must be non-empty and contain no duplicates'
      end

      from = filters[:created_from]
      to = filters[:created_to]
      unless [from, to].compact.all? { |value| value.is_a?(Integer) && value >= 0 }
        raise ArgumentError, 'created_from and created_to must be non-negative Unix seconds'
      end
      raise ArgumentError, 'created_to must be later than created_from' if from && to && from >= to

      filters
    end

    def serialize_products(products)
      raise ArgumentError, 'products must be an array' unless products.is_a?(Array)
      raise ArgumentError, 'products must contain between 1 and 50 items' unless products.length.between?(1, 50)

      products.map do |item|
        raise ArgumentError, 'product items must respond to to_h' unless item.respond_to?(:to_h)

        hash = item.to_h.transform_keys(&:to_sym)
        if !hash[:title].is_a?(String) || hash[:title].strip.empty? ||
           !hash[:quantity].is_a?(Integer) || hash[:quantity] <= 0 ||
           !hash[:unit_amount].is_a?(String) || hash[:unit_amount].strip.empty?
          raise ArgumentError, 'each product requires title (String), quantity (positive Integer), and unit_amount (String)'
        end

        hash.reject do |key, value|
          (key == :description && value.nil?) || key == :image_url || key == :imageUrl
        end
      end
    end
  end
end
