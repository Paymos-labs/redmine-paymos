# frozen_string_literal: true

require 'securerandom'
require 'uri'

class PaymosInvoicesController < ApplicationController
  accept_api_auth :create

  before_action :find_project_by_project_id
  before_action :authorize

  def create
    amount = validate_amount(params[:amount])
    currency = resolve_currency(params[:currency])
    external_order_id = resolve_external_order_id(params[:external_order_id])
    network = if RedminePaymos::Client::SUPPORTED_CRYPTO_ASSETS.include?(currency)
                present_string(params[:network])&.upcase
              end
    client_id = present_string(params[:client_id])
    customer_fee_percent = parse_customer_fee_percent(params[:customer_fee_percent])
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
  rescue RedminePaymos::ConfigurationError, ArgumentError => e
    render_paymos_error(e.message, status: :unprocessable_entity)
  rescue RedminePaymos::ApiError => e
    http_status = (400..499).cover?(e.status) ? e.status : :bad_gateway
    render_paymos_error(e.detail, status: http_status, code: e.code)
  rescue RedminePaymos::Error => e
    render_paymos_error(e.message, status: :bad_gateway)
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

  def resolve_external_order_id(raw)
    provided = present_string(raw)
    return provided unless provided.nil?

    identifier = @project.respond_to?(:identifier) ? @project.identifier.to_s : 'project'
    "redmine-#{identifier}-#{Time.now.to_i}-#{SecureRandom.hex(4)}"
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
    uri = URI.parse(url)
    uri.is_a?(URI::HTTPS) && !uri.host.to_s.empty?
  rescue URI::InvalidURIError
    false
  end

  def translate_error(key, fallback)
    respond_to?(:l) ? l(key) : fallback
  end

  def render_paymos_error(message, status:, code: nil)
    payload = { error: message }
    payload[:code] = code unless code.to_s.empty?

    respond_to do |format|
      format.json { render json: payload, status: status }
      format.html do
        flash[:error] = respond_to?(:l) ? l(:error_paymos_invoice_failed, message: message) : message
        redirect_to project_path(@project)
      end
    end
  end
end
