# frozen_string_literal: true

require 'json'
require 'time'

module RedminePaymos
  VERSION = '1.0.0'
  DEFAULT_BASE_URL = 'https://api.paymos.io'

  class Error < StandardError; end
  class ConfigurationError < Error; end
  class SignatureMismatchError < Error; end
  class TimestampSkewError < Error; end

  class ApiError < Error
    attr_reader :status, :body, :headers, :problem

    def initialize(status, body, headers = {})
      @status = Integer(status)
      @body = body.to_s
      @headers = headers.to_h.transform_keys { |key| key.to_s.downcase }
      @problem = parse_problem(@body)
      super("Paymos API #{@status}: #{detail}")
    end

    def type
      problem&.fetch('type', nil)
    end

    def title
      problem&.fetch('title', nil)
    end

    def code
      problem&.fetch('code', nil).to_s
    end

    def field
      problem&.fetch('field', nil)
    end

    def errors
      value = problem.is_a?(Hash) ? problem['errors'] : nil
      value.is_a?(Array) ? value : []
    end

    def detail
      value = problem&.fetch('detail', nil)
      value ||= code unless code.empty?
      value ||= title
      value ||= body unless body.empty?
      value || 'empty response'
    end

    def retry_after_seconds(now: Time.now)
      value = headers['retry-after']
      return nil if value.nil? || value.empty?
      return value.to_i if value.match?(/\A\d+\z/)

      [(Time.httpdate(value) - now).ceil, 0].max
    rescue ArgumentError
      nil
    end

    private

    def parse_problem(value)
      parsed = value.empty? ? nil : JSON.parse(value)
      canonical_problem?(parsed) ? parsed : nil
    rescue JSON::ParserError
      nil
    end

    def canonical_problem?(value)
      value.is_a?(Hash) &&
        value['type'].is_a?(String) &&
        value['title'].is_a?(String) &&
        value['status'].is_a?(Integer) &&
        value['status'] == status &&
        value['detail'].is_a?(String) &&
        value['code'].is_a?(String)
    end
  end

  class ValidationError < ApiError; end
  class AuthenticationError < ApiError; end
  class PermissionError < AuthenticationError; end
  class NotFoundError < ApiError; end
  class ConflictError < ApiError; end
  class GoneError < ApiError; end
  class RateLimitError < ApiError; end
  class ServerError < ApiError; end
  class UnavailableError < ServerError; end

  ERROR_TYPES = {
    400 => ValidationError,
    401 => AuthenticationError,
    403 => PermissionError,
    404 => NotFoundError,
    409 => ConflictError,
    410 => GoneError,
    429 => RateLimitError,
    503 => UnavailableError
  }.freeze

  def self.api_error(status, body, headers = {})
    code = Integer(status)
    klass = ERROR_TYPES.fetch(code, code >= 500 ? ServerError : ApiError)
    klass.new(code, body, headers)
  end

  Response = Struct.new(:status, :body, :headers, keyword_init: true) do
    def initialize(status:, body:, headers: {})
      normalized_headers = headers.to_h.transform_values { |value| String(value) }.freeze
      super(status: Integer(status), body: String(body), headers: normalized_headers)
      freeze
    end
  end
end
