# frozen_string_literal: true

require "spec_helper"

RSpec.describe TeimasAuthenticationSystem::Keycloak::ManagementSystem do
  let(:configuration) { :configuration }
  let(:auth_server_url) { "https://keycloak.example.com" }
  let(:realm) { "realm" }
  let(:client_id) { "client-id" }
  let(:client_secret) { "client-secret" }
  let(:service) { instance_double(described_class::ClientService, access_token: "token") }

  describe ".create_or_update_user!" do
    before do
      allow(described_class::ClientService).to receive(:execute).and_yield(service)
      allow(described_class).to receive(:reset_password!)
      allow(described_class).to receive(:find_clients)
      allow(described_class).to receive(:find_client_role)
      allow(described_class).to receive(:add_client_roles_to_user!)
      allow(described_class).to receive(:find_realm_role)
      allow(described_class).to receive(:add_realm_roles_to_user!)
      allow(described_class).to receive(:find_group)
      allow(described_class).to receive(:add_group_to_user!)
    end

    it "includes attributes when creating a user" do
      allow(described_class).to receive(:find_users).and_return([])

      expect(described_class).to receive(:create_user!).with(
        auth_server_url,
        realm,
        service,
        {
          username: "login@example.com",
          email: "user@example.com",
          firstName: nil,
          lastName: nil,
          enabled: true,
          attributes: { "locale" => ["es"] }
        }
      ).and_return({ "id" => "user-id" })

      result = described_class.create_or_update_user!(
        configuration,
        auth_server_url,
        realm,
        client_id,
        client_secret,
        {
          username: "login@example.com",
          email: "user@example.com",
          attributes: { "locale" => ["es"] }
        }
      )

      expect(result).to eq({ "id" => "user-id" })
    end

    it "resets password when creating a user with password" do
      allow(described_class).to receive(:find_users).and_return([])
      allow(described_class).to receive(:create_user!).and_return({ "id" => "user-id" })

      expect(described_class).to receive(:reset_password!).with(
        auth_server_url,
        realm,
        service,
        "user-id",
        {
          type: "password",
          temporary: true,
          value: "secret"
        }
      )

      described_class.create_or_update_user!(
        configuration,
        auth_server_url,
        realm,
        client_id,
        client_secret,
        {
          username: "login@example.com",
          email: "user@example.com",
          password: "secret"
        }
      )
    end

    it "updates attributes for an existing user without creating or resetting password" do
      existing_user = { "id" => "user-id", "attributes" => { "existing" => ["1"] } }
      updated_user = existing_user.merge("attributes" => { "existing" => ["1"], "locale" => ["es"] })

      allow(described_class).to receive(:find_users).and_return([existing_user])
      allow(described_class).to receive(:update_user!).and_return(updated_user)

      expect(described_class).not_to receive(:create_user!)
      expect(described_class).not_to receive(:reset_password!)
      expect(described_class).to receive(:update_user!).with(
        auth_server_url,
        realm,
        service,
        "user-id",
        {
          "id" => "user-id",
          "attributes" => { "existing" => ["1"], "locale" => ["es"] }
        }
      ).and_return(updated_user)

      result = described_class.create_or_update_user!(
        configuration,
        auth_server_url,
        realm,
        client_id,
        client_secret,
        {
          username: "login@example.com",
          email: "user@example.com",
          password: "secret",
          attributes: { "locale" => ["es"] }
        }
      )

      expect(result).to eq(updated_user)
    end

    it "does not search by email when the username matches" do
      existing_user = { "id" => "user-id" }

      expect(described_class).to receive(:find_users).with(
        auth_server_url,
        realm,
        service,
        { username: "user@example.com" }
      ).and_return([existing_user])

      expect(described_class).not_to receive(:find_users).with(
        auth_server_url,
        realm,
        service,
        { email: "user@example.com" }
      )
      expect(described_class).not_to receive(:create_user!)

      result = described_class.create_or_update_user!(
        configuration,
        auth_server_url,
        realm,
        client_id,
        client_secret,
        {
          username: "user@example.com",
          email: "user@example.com"
        }
      )

      expect(result).to eq(existing_user)
    end

    it "reuses the user found by email when the stored username does not match" do
      existing_user = { "id" => "66882947", "username" => "mcgonzalez" }

      allow(described_class).to receive(:find_users).with(
        auth_server_url,
        realm,
        service,
        { username: "mcgonzalez@sanea2.es" }
      ).and_return([])

      allow(described_class).to receive(:find_users).with(
        auth_server_url,
        realm,
        service,
        { email: "mcgonzalez@sanea2.es" }
      ).and_return([existing_user])

      expect(described_class).not_to receive(:create_user!)

      result = described_class.create_or_update_user!(
        configuration,
        auth_server_url,
        realm,
        client_id,
        client_secret,
        {
          username: "mcgonzalez@sanea2.es",
          email: "mcgonzalez@sanea2.es"
        }
      )

      expect(result).to eq(existing_user)
    end

    it "creates the user when neither the username nor the email match" do
      allow(described_class).to receive(:find_users).with(
        auth_server_url,
        realm,
        service,
        { username: "login@example.com" }
      ).and_return([])

      expect(described_class).to receive(:find_users).with(
        auth_server_url,
        realm,
        service,
        { email: "user@example.com" }
      ).and_return([])

      expect(described_class).to receive(:create_user!).and_return({ "id" => "user-id" })

      result = described_class.create_or_update_user!(
        configuration,
        auth_server_url,
        realm,
        client_id,
        client_secret,
        {
          username: "login@example.com",
          email: "user@example.com"
        }
      )

      expect(result).to eq({ "id" => "user-id" })
    end

    it "raises when the email matches more than one user" do
      allow(described_class).to receive(:find_users).with(
        auth_server_url,
        realm,
        service,
        { username: "mcgonzalez@sanea2.es" }
      ).and_return([])

      allow(described_class).to receive(:find_users).with(
        auth_server_url,
        realm,
        service,
        { email: "mcgonzalez@sanea2.es" }
      ).and_return([{ "id" => "first-id" }, { "id" => "second-id" }])

      expect(described_class).not_to receive(:create_user!)
      expect(described_class).not_to receive(:update_user!)

      expect do
        described_class.create_or_update_user!(
          configuration,
          auth_server_url,
          realm,
          client_id,
          client_secret,
          {
            username: "mcgonzalez@sanea2.es",
            email: "mcgonzalez@sanea2.es",
            attributes: { "locale" => ["es"] }
          }
        )
      end.to raise_error(TeimasAuthenticationSystem::AmbiguousKeycloakUserError, /mcgonzalez@sanea2\.es/)
    end

    it "propagates search failures instead of creating a duplicated user" do
      allow(described_class).to receive(:find_users).and_raise(RestClient::Forbidden)

      expect(described_class).not_to receive(:create_user!)

      expect do
        described_class.create_or_update_user!(
          configuration,
          auth_server_url,
          realm,
          client_id,
          client_secret,
          {
            username: "login@example.com",
            email: "user@example.com"
          }
        )
      end.to raise_error(RestClient::Forbidden)
    end
  end

  describe ".find_users" do
    it "propagates search errors instead of returning nil" do
      allow(RestClient).to receive(:get).and_raise(RestClient::Forbidden)

      expect do
        described_class.send(:find_users, auth_server_url, realm, service, { username: "login@example.com" })
      end.to raise_error(RestClient::Forbidden)
    end
  end

  describe ".update_user!" do
    let(:user_data) do
      {
        "id" => "user-id",
        "email" => "user@example.com",
        "firstName" => "Ada",
        "lastName" => "Lovelace",
        "attributes" => { "existing" => ["1"] }
      }
    end

    it "updates only attributes for an existing user" do
      response = instance_double("RestClient::Response", body: "")
      allow(response).to receive(:return!).and_return(response)

      expect(RestClient).to receive(:put) do |url, body, headers, &block|
        expect(url).to eq("https://keycloak.example.com/admin/realms/realm/users/user-id")
        expect(headers["Authorization"]).to eq("Bearer token")

        payload = JSON.parse(body)
        expect(payload["id"]).to eq("user-id")
        expect(payload["email"]).to eq("user@example.com")
        expect(payload["firstName"]).to eq("Ada")
        expect(payload["lastName"]).to eq("Lovelace")
        expect(payload["attributes"]).to eq(
          "existing" => ["1"],
          "locale" => ["es"]
        )

        block.call(response, nil, nil)
      end

      result = described_class.send(
        :update_user!,
        auth_server_url,
        realm,
        service,
        "user-id",
        user_data.merge("attributes" => { "existing" => ["1"], "locale" => ["es"] })
      )

      expect(result["attributes"]).to eq(
        "existing" => ["1"],
        "locale" => ["es"]
      )
    end

    it "propagates update errors" do
      allow(RestClient).to receive(:put).and_raise(StandardError, "boom")

      expect do
        described_class.send(
          :update_user!,
          auth_server_url,
          realm,
          service,
          "user-id",
          user_data
        )
      end.to raise_error(StandardError, "boom")
    end
  end

  describe ".update_user_attributes!" do
    let(:user_id) { "user-id" }

    before do
      allow(described_class::ClientService).to receive(:execute).and_yield(service)
    end

    def update_attributes
      described_class.update_user_attributes!(
        configuration, auth_server_url, realm, client_id, client_secret, user_id, { "zero_account" => ["42"] }
      )
    end

    it "merges the attributes into the user with that id" do
      allow(described_class).to receive(:find_user_by_id).with(auth_server_url, realm, service, user_id).and_return(
        { "id" => user_id, "username" => "ada", "attributes" => { "locale" => ["es"] } }
      )

      expect(described_class).to receive(:update_user!).with(
        auth_server_url, realm, service, user_id,
        { "id" => user_id, "username" => "ada", "attributes" => { "locale" => ["es"], "zero_account" => ["42"] } }
      ).and_return(:updated)
      expect(described_class).not_to receive(:find_users)
      expect(described_class).not_to receive(:create_user!)

      expect(update_attributes).to eq(:updated)
    end

    it "raises without touching anything when the user does not exist" do
      allow(described_class).to receive(:find_user_by_id).and_return(nil)

      expect(described_class).not_to receive(:update_user!)
      expect(described_class).not_to receive(:create_user!)

      expect { update_attributes }.to raise_error(TeimasAuthenticationSystem::TeimasAuthenticationSystemError)
    end
  end

  describe ".send_update_password_email!" do
    it "asks Keycloak to email the UPDATE_PASSWORD action, returning to the client" do
      allow(described_class::ClientService).to receive(:execute).and_yield(service)

      expect(RestClient).to receive(:put).with(
        "#{auth_server_url}/admin/realms/#{realm}/users/user-id/execute-actions-email?client_id=client-id&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb",
        '["UPDATE_PASSWORD"]',
        hash_including('Authorization' => "Bearer token")
      ).and_return(true)

      described_class.send_update_password_email!(
        configuration, auth_server_url, realm, client_id, client_secret, "user-id", "https://app.example.com/cb"
      )
    end
  end

  describe ".unlock_user!" do
    let(:user_id) { "user-id" }

    before do
      allow(described_class::ClientService).to receive(:execute).and_yield(service)
    end

    def stub_user(attrs)
      allow(described_class).to receive(:find_user_by_id).with(
        auth_server_url, realm, service, user_id
      ).and_return(attrs)
    end

    def unlock
      described_class.unlock_user!(configuration, auth_server_url, realm, client_id, client_secret, user_id)
    end

    it "clears the failure counter when the user is enabled" do
      stub_user({ "id" => user_id, "enabled" => true })

      expect(described_class).to receive(:delete_brute_force_failures!).with(
        auth_server_url, realm, service, user_id
      ).and_return(true)
      expect(described_class).not_to receive(:update_user!)

      expect(unlock).to eq(:temporary_lockout_cleared)
    end

    it "re-enables a user locked out permanently by the brute force protector" do
      stub_user({
        "id" => user_id,
        "enabled" => false,
        "attributes" => { "disabledReason" => ["permanentLockout"] }
      })

      expect(described_class).to receive(:update_user!).with(
        auth_server_url, realm, service, user_id, { enabled: true }
      )
      # enabled: true ya limpia los fallos, así que no se borra el contador por separado
      expect(described_class).not_to receive(:delete_brute_force_failures!)

      expect(unlock).to eq(:permanent_lockout_cleared)
    end

    it "leaves alone a user disabled by an administrator" do
      stub_user({ "id" => user_id, "enabled" => false })

      expect(described_class).not_to receive(:update_user!)
      expect(described_class).not_to receive(:delete_brute_force_failures!)

      expect(unlock).to eq(:disabled_by_admin)
    end

    it "leaves alone a disabled user whose disabledReason is not a lockout" do
      stub_user({
        "id" => user_id,
        "enabled" => false,
        "attributes" => { "disabledReason" => ["offboarding"] }
      })

      expect(described_class).not_to receive(:update_user!)

      expect(unlock).to eq(:disabled_by_admin)
    end

    it "raises when the user does not exist in Keycloak" do
      stub_user(nil)

      expect { unlock }.to raise_error(
        TeimasAuthenticationSystem::TeimasAuthenticationSystemError,
        /No existe el usuario/
      )
    end
  end

  describe ".remove_federated_identities!" do
    let(:user_id) { "user-id" }

    before do
      allow(described_class::ClientService).to receive(:execute).and_yield(service)
    end

    def remove
      described_class.remove_federated_identities!(configuration, auth_server_url, realm, client_id, client_secret, user_id)
    end

    it "deletes every federated identity and returns their aliases" do
      allow(described_class).to receive(:find_federated_identities).with(
        auth_server_url, realm, service, user_id
      ).and_return([
        { "identityProvider" => "entra-id", "userId" => "a", "userName" => "a@example.com" },
        { "identityProvider" => "saml", "userId" => "b", "userName" => "b@example.com" }
      ])

      expect(described_class).to receive(:delete_federated_identity!).with(auth_server_url, realm, service, user_id, "entra-id")
      expect(described_class).to receive(:delete_federated_identity!).with(auth_server_url, realm, service, user_id, "saml")

      expect(remove).to eq(%w[entra-id saml])
    end

    it "skips an identity without a provider alias" do
      allow(described_class).to receive(:find_federated_identities).and_return([{ "userId" => "a" }])

      expect(described_class).not_to receive(:delete_federated_identity!)

      expect(remove).to eq([])
    end

    it "deletes nothing when the user has no federated identities" do
      allow(described_class).to receive(:find_federated_identities).and_return([])

      expect(described_class).not_to receive(:delete_federated_identity!)

      expect(remove).to eq([])
    end

    it "returns an empty list when the user does not exist in Keycloak" do
      allow(described_class).to receive(:find_federated_identities).and_return(nil)

      expect(described_class).not_to receive(:delete_federated_identity!)

      expect(remove).to eq([])
    end

    it "propagates a failure while deleting a link" do
      allow(described_class).to receive(:find_federated_identities).and_return([{ "identityProvider" => "saml" }])
      allow(described_class).to receive(:delete_federated_identity!).and_raise(RestClient::Forbidden)

      expect { remove }.to raise_error(RestClient::Forbidden)
    end
  end

  describe ".find_federated_identities and .delete_federated_identity!" do
    let(:user_id) { "user-id" }
    let(:base_url) { "https://keycloak.example.com/admin/realms/realm/users/user-id/federated-identity" }

    def response(code:, body: "")
      instance_double(RestClient::Response, code: code, body: body).tap do |double|
        allow(double).to receive(:return!).and_return(double)
      end
    end

    it "reads the links of the user and parses them" do
      allow(RestClient).to receive(:get).with(base_url, anything) do |_url, _headers, &block|
        block.call(response(code: 200, body: '[{"identityProvider":"saml"}]'), nil, nil)
      end

      expect(described_class.find_federated_identities(auth_server_url, realm, service, user_id))
        .to eq([{ "identityProvider" => "saml" }])
    end

    it "returns nil when Keycloak answers 404" do
      allow(RestClient).to receive(:get) { |_url, _headers, &block| block.call(response(code: 404), nil, nil) }

      expect(described_class.find_federated_identities(auth_server_url, realm, service, user_id)).to be_nil
    end

    it "propagates a Keycloak error other than 404 when reading the links" do
      forbidden = instance_double(RestClient::Response, code: 403)
      allow(forbidden).to receive(:return!).and_raise(RestClient::Forbidden)
      allow(RestClient).to receive(:get) { |_url, _headers, &block| block.call(forbidden, nil, nil) }

      expect { described_class.find_federated_identities(auth_server_url, realm, service, user_id) }
        .to raise_error(RestClient::Forbidden)
    end

    it "treats a link that is already gone as removed" do
      expect(RestClient).to receive(:delete).with("#{base_url}/saml", anything) do |_url, _headers, &block|
        block.call(instance_double(RestClient::Response, code: 404), nil, nil)
      end

      expect(described_class.delete_federated_identity!(auth_server_url, realm, service, user_id, "saml")).to be(true)
    end

    it "deletes one link by provider alias, escaping it" do
      expect(RestClient).to receive(:delete).with("#{base_url}/my%20idp", anything) do |_url, _headers, &block|
        block.call(response(code: 204), nil, nil)
      end

      expect(described_class.delete_federated_identity!(auth_server_url, realm, service, user_id, "my idp")).to be(true)
    end
  end
end
