# frozen_string_literal: true

require 'securerandom'
require 'uri'

class PaymosInvoicesController < ApplicationController
  PROBLEM_TYPE_BASE = 'https://paymos.io/docs/errors/codes#'
  PROBLEM_CONTENT_TYPE = 'application/problem+json; charset=utf-8'
  ALLOWED_PAYMENT_HOSTS = %w[checkout.paymos.io pay.paymos.io].freeze

  PROBLEM_TITLES = {
    400 => 'Bad Request',
    401 => 'Unauthorized',
    403 => 'Forbidden',
    404 => 'Not Found',
    405 => 'Method Not Allowed',
    409 => 'Conflict',
    422 => 'Unprocessable Entity',
    429 => 'Too Many Requests',
    500 => 'Internal Server Error',
    502 => 'Bad Gateway',
    503 => 'Service Unavailable',
    504 => 'Gateway Timeout'
  }.freeze

  UPSTREAM_STATUS_PROBLEMS = {
    400 => { code: 'upstream_bad_request', detail: 'Paymos API rejected the invoice request.' },
    401 => { code: 'upstream_unauthorized', detail: 'Paymos API authentication failed.' },
    403 => { code: 'upstream_forbidden', detail: 'Paymos API refused the invoice request.' },
    404 => { code: 'upstream_not_found', detail: 'Requested Paymos resource was not found.' },
    409 => { code: 'upstream_conflict', detail: 'Paymos API reported an invoice conflict.' },
    422 => { code: 'validation_failed', detail: 'Paymos API rejected the invoice parameters.' },
    429 => { code: 'rate_limited', detail: 'Paymos API rate limit exceeded. Please retry later.' }
  }.freeze

  accept_api_auth :create

  before_action :find_project_by_project_id
  before_action :authorize

  def create
    admin = current_user_admin?

    if admin
      client_id = present_string(params[:client_id])
      raw_fee = present_string(params[:customer_fee_percent]) || present_string(plugin_settings['customer_fee_percent'])
      customer_fee_percent = parse_customer_fee_percent(raw_fee)
    else
      actor = current_actor
      actor_id = if actor && !(actor.respond_to?(:anonymous?) && actor.anonymous?) && actor.respond_to?(:id)
                   present_string(actor.id)
                 end
      if actor_id.nil? || actor_id == '0'
        render_paymos_error(
          status_code: 401,
          title: problem_title_for_status(401),
          code: 'authentication_required',
          detail: 'Authenticated user is required to create a Paymos invoice.'
        )
        return
      end

      provided_client_id = present_string(params[:client_id])
      if !provided_client_id.nil? && provided_client_id != actor_id
        render_paymos_error(
          status_code: 403,
          title: problem_title_for_status(403),
          code: 'forbidden_client_id',
          detail: 'client_id must match the authenticated Redmine user.'
        )
        return
      end
      client_id = actor_id

      unless present_string(params[:customer_fee_percent]).nil?
        render_paymos_error(
          status_code: 403,
          title: problem_title_for_status(403),
          code: 'forbidden_customer_fee_percent',
          detail: 'Only administrators may override customer_fee_percent.'
        )
        return
      end
      customer_fee_percent = parse_customer_fee_percent(plugin_settings['customer_fee_percent'])
    end

    amount = validate_amount(params[:amount])
    currency = resolve_currency(params[:currency])
    external_order_id = resolve_external_order_id(params[:external_order_id], admin: admin)
    network = if RedminePaymos::Client::SUPPORTED_CRYPTO_ASSETS.include?(currency)
                present_string(params[:network])&.upcase
              end
    products = normalize_products(params[:products])

    invoice = build_client.create_invoice(
      amount: amount,
      currency: currency,
      external_order_id: external_order_id,
      network: network,
      customer_fee_percent: customer_fee_percent,
      client_id: client_id,
      products: products
    )

    payment_url = invoice['payment_url'].to_s

    respond_to do |format|
      format.json { render json: invoice, status: :created }
      format.html do
        if safe_payment_url?(payment_url)
          redirect_to payment_url, allow_other_host: true
        else
          flash[:error] = translate_error(:error_paymos_invalid_payment_url, 'Paymos returned an invalid checkout URL.')
          redirect_to project_path(@project)
        end
      end
    end
  rescue ArgumentError => e
    log_warn("Paymos invoice request rejected (#{e.class})")
    render_paymos_error(
      status_code: 422,
      title: problem_title_for_status(422),
      code: 'invalid_invoice_request',
      detail: 'Invalid invoice request parameters.'
    )
  rescue RedminePaymos::ConfigurationError => e
    log_warn("Paymos plugin configuration error (#{e.class})")
    render_paymos_error(
      status_code: 500,
      title: problem_title_for_status(500),
      code: 'paymos_not_configured',
      detail: 'Paymos payment gateway is not configured.'
    )
  rescue RedminePaymos::ApiError => e
    http_status = (400..499).cover?(e.status) ? e.status : 502
    log_warn("Paymos API request failed (status=#{e.status}, class=#{e.class})")
    mapped = UPSTREAM_STATUS_PROBLEMS.fetch(
      http_status,
      if (400..499).cover?(http_status)
        { code: 'upstream_request_failed', detail: 'The upstream Paymos API request failed.' }
      else
        { code: 'upstream_error', detail: 'Paymos upstream service is currently unavailable.' }
      end
    )
    render_paymos_error(
      status_code: http_status,
      title: problem_title_for_status(http_status),
      code: mapped[:code],
      detail: mapped[:detail]
    )
  rescue RedminePaymos::Error => e
    log_warn("Paymos upstream error (#{e.class})")
    render_paymos_error(
      status_code: 502,
      title: problem_title_for_status(502),
      code: 'upstream_error',
      detail: 'Paymos upstream service is currently unavailable.'
    )
  end

  private

  def build_client
    RedminePaymos::Client.from_settings(plugin_settings)
  end

  def plugin_settings
    raw = Setting.plugin_redmine_paymos if defined?(Setting) && Setting.respond_to?(:plugin_redmine_paymos)
    raw.is_a?(Hash) ? raw : {}
  end

  def validate_amount(raw)
    value = raw.to_s.strip
    unless value.match?(/\A\d+(?:\.\d{1,8})?\z/) && value.delete('.').to_i.positive?
      raise ArgumentError, translate_error(:error_paymos_invalid_amount, 'Invoice amount must be a positive decimal string.')
    end

    value
  end

  def resolve_currency(raw)
    value = present_string(raw) || present_string(plugin_settings['default_currency']) || 'USD'
    value.upcase
  end

  def current_actor
    return nil unless defined?(::User) && ::User.respond_to?(:current)

    ::User.current
  end

  def current_user_admin?
    actor = current_actor
    !!(actor && actor.respond_to?(:admin?) && actor.admin?)
  end

  def resolve_external_order_id(raw, admin: current_user_admin?)
    identifier = @project.respond_to?(:identifier) ? present_string(@project.identifier) || 'project' : 'project'
    prefix = "redmine-#{identifier}-"
    provided = present_string(raw)
    if provided.nil?
      return "#{prefix}#{Time.now.to_i}-#{SecureRandom.hex(4)}"[0, 128]
    end

    return provided if admin

    scoped = provided.start_with?(prefix) ? provided : "#{prefix}#{provided}"
    scoped[0, 128].rstrip
  end

  def parse_customer_fee_percent(raw)
    value = present_string(raw)
    return nil if value.nil?
    raise ArgumentError, 'customer_fee_percent must be an integer between 0 and 100' unless value.match?(/\A\d+\z/)

    parsed = value.to_i
    unless parsed.between?(0, 100)
      raise ArgumentError, 'customer_fee_percent must be an integer between 0 and 100'
    end

    parsed
  end

  def normalize_products(raw)
    return nil if raw.nil?
    raise ArgumentError, 'products must be an array' unless raw.is_a?(Array)

    raw.map do |item|
      hash = if item.respond_to?(:permit)
               item.permit(:title, :description, :quantity, :unit_amount).to_h
             elsif item.respond_to?(:to_h)
               item.to_h
             else
               raise ArgumentError, 'each product must be a hash'
             end

      symbolized = hash.transform_keys(&:to_sym)
      if symbolized[:quantity].is_a?(String) && symbolized[:quantity].match?(/\A\d+\z/)
        symbolized[:quantity] = symbolized[:quantity].to_i
      end
      symbolized
    end
  end

  def present_string(value)
    str = value.to_s.strip
    str.empty? ? nil : str
  end

  def safe_payment_url?(url)
    return false unless url.is_a?(String) && !url.empty?
    return false unless url.ascii_only?
    return false if url.match?(/[\x00-\x1f\x7f\s\\]/)
    return false unless url.match?(%r{\Ahttps://}i)

    after_scheme = url[8..]
    authority = after_scheme.split(%r{[/?#]}, 2).first.to_s
    return false if authority.empty? || authority.include?('@') || authority.include?('%')

    auth_match = authority.match(/\A([^:\[\]]+)(?::(\d{1,5}))?\z/)
    return false if auth_match.nil?

    raw_host = auth_match[1]
    raw_port = auth_match[2]
    return false if raw_port && raw_port != '443'

    host = raw_host.downcase
    return false unless ALLOWED_PAYMENT_HOSTS.include?(host)

    uri = URI.parse(url)
    return false unless uri.is_a?(URI::HTTPS)
    return false unless uri.userinfo.nil? && uri.user.nil? && uri.password.nil?
    return false unless uri.hostname.to_s.downcase == host
    return false unless uri.port.nil? || uri.port == 443

    true
  rescue URI::InvalidURIError
    false
  end

  def translate_error(key, fallback)
    respond_to?(:l) ? l(key) : fallback
  end

  def problem_title_for_status(status_code)
    PROBLEM_TITLES.fetch(status_code, status_code >= 500 ? 'Bad Gateway' : 'Request Failed')
  end

  def log_warn(message)
    logger.warn(message) if respond_to?(:logger) && logger
  end

  def render_paymos_error(status_code:, title:, code:, detail:)
    respond_to do |format|
      format.json do
        if respond_to?(:response) && response.respond_to?(:headers)
          response.headers['X-Content-Type-Options'] = 'nosniff'
          response.headers['Cache-Control'] = 'no-store'
        end

        render json: {
          type: "#{PROBLEM_TYPE_BASE}#{code}",
          title: title,
          status: status_code,
          detail: detail,
          code: code
        }, status: status_code, content_type: PROBLEM_CONTENT_TYPE
      end
      format.html do
        flash[:error] = respond_to?(:l) ? l(:error_paymos_invoice_failed, message: detail) : detail
        redirect_to project_path(@project)
      end
    end
  end
end
