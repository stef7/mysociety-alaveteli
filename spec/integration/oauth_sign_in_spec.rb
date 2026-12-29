require 'spec_helper'
require 'integration/alaveteli_dsl'

RSpec.describe 'signing in to other software with an Alaveteli account' do
  let(:user) { FactoryBot.create(:user) }
  let(:client_id) { 'https://client.example/oauth.json' }
  let(:redirect_uri) { 'https://client.example/' }
  let(:verifier) { SecureRandom.hex(32) }

  let(:authorize_params) do
    {
      client_id: client_id,
      redirect_uri: redirect_uri,
      response_type: 'code',
      state: 'abc123',
      code_challenge: Doorkeeper::AccessGrant.generate_code_challenge(verifier),
      code_challenge_method: 'S256'
    }
  end

  before do
    allow(AlaveteliConfiguration).to receive(:enable_oauth).and_return(true)

    # The software's own site, so there is no real one to fetch from
    allow_any_instance_of(Doorkeeper::HttpFetcher).
      to receive(:fetch).with(client_id).and_return(
        {
          client_id: client_id,
          client_name: 'FOI Helper',
          redirect_uris: [redirect_uri]
        }.to_json
      )
    Doorkeeper::OAuth::ClientIdMetadataDocument.cache.clear
  end

  def start
    visit "/oauth/authorize?#{authorize_params.to_query}"
  end

  def sign_in
    within '#signin_form' do
      fill_in 'Your e-mail:', with: user.email
      fill_in 'Password:', with: 'jonespassword'
      click_button 'Sign in'
    end
  end

  def callback_params
    Rack::Utils.parse_query(URI(current_url).query)
  end

  def request_token(params)
    page.driver.post('/oauth/token', params.merge(client_id: client_id))
    JSON.parse(page.driver.response.body)
  end

  def exchange_code
    request_token(grant_type: 'authorization_code',
                  code: callback_params['code'],
                  code_verifier: verifier,
                  redirect_uri: redirect_uri)
  end

  def token_status(token)
    page.driver.get('/oauth/token/info', {},
                    'HTTP_AUTHORIZATION' => "Bearer #{token}")
    page.driver.response.status
  end

  def approve
    start
    sign_in
    click_button 'Allow'
    exchange_code
  end

  it 'asks the user to sign in and approve, then issues a token' do
    start
    sign_in

    expect(page).to have_content('client.example: FOI Helper')
    expect(page).to have_content('Read public information on this site')
    click_button 'Allow'

    expect(current_url).to start_with(redirect_uri)
    expect(callback_params).
      to include('state' => 'abc123', 'iss' => 'http://test.host')

    token = exchange_code
    expect(token).to include('token_type' => 'Bearer', 'scope' => 'read')
    expect(token_status(token['access_token'])).to eq(200)
    expect(Doorkeeper::AccessToken.last.resource_owner_id).to eq(user.id)
  end

  it 'asks for a two factor authentication code first' do
    allow(AlaveteliConfiguration).
      to receive(:enable_two_factor_auth).and_return(true)
    user.otp_regenerate_secret
    user.update!(otp_counter: nil, otp_enabled: true)

    start
    sign_in
    expect(page).to have_no_button('Allow')

    fill_in 'Code from your authenticator app', with: user.otp_code
    click_button 'Verify'
    expect(page).to have_button('Allow')
  end

  context 'when the software runs on the computer of the user' do
    let(:redirect_uri) { 'http://localhost/' }

    it 'can return to any port there' do
      authorize_params[:redirect_uri] = 'http://localhost:5123/'
      start
      sign_in
      click_button 'Allow'

      expect(current_url).to start_with('http://localhost:5123/?')
      expect(callback_params).to include('code')
    end
  end

  it 'does not issue a code when the user says no' do
    start
    sign_in
    click_button 'Deny'

    expect(callback_params).to include('error' => 'access_denied')
    expect(callback_params).not_to include('code')
  end

  it 'refuses a request without PKCE' do
    authorize_params.delete(:code_challenge)
    start
    sign_in

    expect(page).to have_no_button('Allow')
  end

  it 'lets the user revoke access from their profile' do
    token = approve['access_token']

    visit show_user_profile_path(url_name: user.url_name)
    click_link 'Connected software'
    expect(page).to have_content('client.example: FOI Helper')
    click_button 'Revoke'

    expect(page).to have_no_content('client.example: FOI Helper')
    expect(token_status(token)).to eq(401)
  end

  it 'refreshes a token' do
    old = approve
    new = request_token(grant_type: 'refresh_token',
                        refresh_token: old['refresh_token'])

    expect(token_status(new['access_token'])).to eq(200)
    expect(token_status(old['access_token'])).to eq(401)
  end

  it 'refuses the token of a banned user' do
    token = approve['access_token']
    user.update!(ban_text: 'Banned')

    expect(token_status(token)).to eq(401)
  end

  it 'refuses the token of a closed account' do
    token = approve['access_token']
    user.close!

    expect(token_status(token)).to eq(401)
  end

  it 'does not store tokens in plain text' do
    token = approve['access_token']

    expect(Doorkeeper::AccessToken.last.token).not_to eq(token)
  end

  it 'deletes tokens with the user' do
    approve
    user.destroy!

    expect(Doorkeeper::AccessToken.count).to eq(0)
  end

  context 'when it is turned off', local_requests: false do
    before do
      allow(AlaveteliConfiguration).
        to receive(:enable_oauth).and_return(false)
    end

    it 'has no OAuth pages' do
      paths = %w[/oauth/authorize /oauth/authorized_applications
                 /oauth/token/info /.well-known/oauth-authorization-server]

      statuses = paths.map do |path|
        visit path
        page.status_code
      end
      expect(statuses).to all(eq(404))
    end

    it 'does not link to connected software' do
      using_session(login(user)) do
        visit show_user_profile_path(url_name: user.url_name)
        expect(page).to have_no_link('Connected software')
      end
    end
  end
end
