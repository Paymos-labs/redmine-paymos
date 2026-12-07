# frozen_string_literal: true

require 'json'

class PaymosWebhooksController < ApplicationController
  skip_before_action :verify_authenticity_token, only: [:receive], raise: false
  skip_before_action :check_if_login_required, only: [:receive], raise: false
  skip_before_action :check_password_change, only: [:receive], raise: false
  skip_before_action :check_twofa_activation, only: [:receive], raise: false

  def receive
    secret = plugin_settings['webhook_secret'].to_s.strip
    if secret.empty?
      log_warn('Paymos webhook received while webhook_secret is not configured')
      return render json: { error: 'Webhook verification is not configured' }, status: :unauthorized
    end

    raw_body = request.raw_post.to_s
    signature_header = request.headers['X-Webhook-Signature'].to_s

    begin
      RedminePaymos::Client.verify_webhook!(
        raw_body: raw_body,
        signature_header: signature_header,
        secret: secret
      )
    rescue RedminePaymos::TimestampSkewError
      return render json: { error: 'Webhook timestamp is outside the allowed replay window' }, status: :unauthorized
    rescue RedminePaymos::SignatureMismatchError
      return render json: { error: 'Invalid webhook signature' }, status: :unauthorized
    end

    begin
      event = JSON.parse(raw_body)
    rescue JSON::ParserError
      return render json: { error: 'Invalid JSON payload' }, status: :bad_request
    end

    unless event.is_a?(Hash) &&
           event['event_id'].is_a?(String) && !event['event_id'].strip.empty? &&
           event['event_type'].is_a?(String) && !event['event_type'].strip.empty?
      return render json: { error: 'Malformed webhook event payload' }, status: :bad_request
    end

    if defined?(Redmine::Hook)
      Redmine::Hook.call_hook(
        :paymos_webhook_received,
        event: event,
        raw_body: raw_body,
        signature: signature_header
      )
    end

    render json: {
      received: true,
      event_id: event['event_id'],
      event_type: event['event_type']
    }, status: :ok
  end

  private

  def plugin_settings
    raw = Setting.plugin_redmine_paymos if defined?(Setting) && Setting.respond_to?(:plugin_redmine_paymos)
    raw.is_a?(Hash) ? raw : {}
  end

  def log_warn(message)
    logger.warn(message) if respond_to?(:logger) && logger
  end
end
