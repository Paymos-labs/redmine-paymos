# frozen_string_literal: true

require 'json'

class PaymosWebhooksController < ApplicationController
  PROBLEM_TYPE_BASE = 'https://paymos.io/docs/errors/codes#'
  PROBLEM_CONTENT_TYPE = 'application/problem+json; charset=utf-8'

  skip_before_action :verify_authenticity_token, only: [:receive], raise: false
  skip_before_action :check_if_login_required, only: [:receive], raise: false
  skip_before_action :check_password_change, only: [:receive], raise: false
  skip_before_action :check_twofa_activation, only: [:receive], raise: false

  def receive
    secret = plugin_settings['webhook_secret'].to_s.strip
    if secret.empty?
      log_warn('Paymos webhook received while webhook_secret is not configured')
      return render_problem(
        status_code: 401,
        title: 'Unauthorized',
        code: 'invalid_signature',
        detail: 'Invalid webhook signature.'
      )
    end

    raw_body = request.raw_post.to_s
    signature_header = request.headers['X-Webhook-Signature'].to_s

    begin
      RedminePaymos::Client.verify_webhook!(
        raw_body: raw_body,
        signature_header: signature_header,
        secret: secret
      )
    rescue RedminePaymos::TimestampSkewError, RedminePaymos::SignatureMismatchError, RedminePaymos::Error
      return render_problem(
        status_code: 401,
        title: 'Unauthorized',
        code: 'invalid_signature',
        detail: 'Invalid webhook signature.'
      )
    end

    begin
      event = JSON.parse(raw_body)
    rescue JSON::ParserError
      return render_problem(
        status_code: 400,
        title: 'Bad Request',
        code: 'invalid_json',
        detail: 'Invalid JSON payload.'
      )
    end

    unless event.is_a?(Hash) &&
           event['event_id'].is_a?(String) && !event['event_id'].strip.empty? &&
           event['event_type'].is_a?(String) && !event['event_type'].strip.empty?
      return render_problem(
        status_code: 400,
        title: 'Bad Request',
        code: 'invalid_payload',
        detail: 'Malformed webhook event payload.'
      )
    end

    api_key = plugin_settings['api_key'].to_s.strip
    unless RedminePaymos::Client.webhook_environment_matches?(
      event,
      api_key: api_key,
      webhook_secret: secret
    )
      log_warn('Paymos webhook rejected due to environment mismatch')
      return render_problem(
        status_code: 403,
        title: 'Forbidden',
        code: 'environment_mismatch',
        detail: 'Webhook event environment does not match configured Paymos credentials.'
      )
    end

    if defined?(Redmine::Hook)
      begin
        Redmine::Hook.call_hook(
          :paymos_webhook_received,
          event: event,
          raw_body: raw_body,
          signature: signature_header
        )
      rescue StandardError => e
        log_error("Paymos webhook hook execution failed (#{e.class})")
        return render_problem(
          status_code: 500,
          title: 'Internal Server Error',
          code: 'webhook_handler_error',
          detail: 'Webhook handler failed.'
        )
      end
    end

    render json: {
      received: true,
      event_id: event['event_id'],
      event_type: event['event_type']
    }, status: :ok
  end

  private

  def render_problem(status_code:, title:, code:, detail:)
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

  def plugin_settings
    raw = Setting.plugin_redmine_paymos if defined?(Setting) && Setting.respond_to?(:plugin_redmine_paymos)
    raw.is_a?(Hash) ? raw : {}
  end

  def log_warn(message)
    logger.warn(message) if respond_to?(:logger) && logger
  end

  def log_error(message)
    return unless respond_to?(:logger) && logger

    logger.respond_to?(:error) ? logger.error(message) : logger.warn(message)
  end
end
