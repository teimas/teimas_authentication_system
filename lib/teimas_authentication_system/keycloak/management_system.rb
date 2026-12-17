module TeimasAuthenticationSystem::Keycloak::ManagementSystem
  require "teimas_authentication_system/keycloak/base"
  require "teimas_authentication_system/exceptions"
  require "erb"

  include TeimasAuthenticationSystem::Keycloak::Base

  # Valor que Keycloak escribe en el atributo disabledReason al deshabilitar a un usuario por agotar los intentos de
  # login, cuando el realm tiene permanent lockout. Es lo único que distingue ese bloqueo de una baja administrativa.
  PERMANENT_LOCKOUT_REASON = "permanentLockout"

  # Crea el usuario en Keycloak o, si ya existe, lo añade al grupo asociado a la aplicación.
  # @param [String] :auth_server_url URL del servidor de keycloak
  # @param [String] :realm Nombre del realm de keycloak. Se obtiene de la cuenta a través del subdominio
  # @param [String] :client_id Id del client, el nombre de la aplicación como client en keycloak. Se obtiene de la cuenta a través del subdominio
  # @param [String] :client_secret Secret del client. Se obtiene de la cuenta a través del subdominio
  # @param [String] :keycloak_configuration Parámetros de configuración de OpenID obtenidos de Keycloak en base a la configuración de la cuenta
  # @param [String, Object>] user_data
  # @option config [String] username: Nombre del usuario en Keycloak.
  # @option config [String] email: Nombre del usuario en Keycloak.
  # @option config [String] first_name: Nombre del usuario
  # @option config [String] last_name: Apellido del usuario
  # @option config [String] password: Contraseña del usuario en Keycloak.
  # @option config [Array] realm_roles_names: Nombres de los roles del dominio asociados al usuario
  # @option config [Array] client_roles_names: Nombres de los roles del cliente asociados al usuario
  # @option config [Array] group_ids: Ids de los grupos asociados al usuario
  # @return Devuelve un hash con los datos del usuario en keycloak si el proceso ha finalizado correctamente.
  def self.create_or_update_user!(configuration, auth_server_url, realm, client_id, client_secret, user_data)
    ClientService.execute(configuration, client_id, client_secret) do |service|
      user = find_existing_user(auth_server_url, realm, service, user_data)
      user_creation_params = {
        username: user_data[:username],
        email: user_data[:email],
        firstName: user_data[:first_name],
        lastName: user_data[:last_name],
        enabled: true
      }
      user_creation_params[:attributes] = user_data[:attributes] if user_data[:attributes].present?

      if user.present?
        if user_data[:attributes].present?
          user["attributes"] = (user["attributes"] || {}).merge(user_data[:attributes])
          user = update_user!(auth_server_url, realm, service, user["id"], user)
        end
      else
        user = create_user!(auth_server_url, realm, service, user_creation_params)

        if user_data[:password].present?
          credential_representation = {
            type: "password",
            temporary: true,
            value: user_data[:password]
          }

          reset_password!(auth_server_url, realm, service, user["id"], credential_representation)
        end
      end

      if user_data[:client_roles_names].present?
        client = find_clients(auth_server_url, realm, service, { first: 10 }).try(:[], 0)
        if client.present?
          client_roles = user_data[:client_roles_names].map do |role_name|
            client_role = find_client_role(auth_server_url, realm, service, client[:id], role_name)
            raise "Cannot find client_role #{role_name}" if client_role.blank?
          end
          if client_roles.present?
            add_client_roles_to_user!(auth_server_url, realm, service, user["id"], client["id"], client_roles)
          end
        else
          raise "Cannot find client #{client_id}"
        end
      end

      if user_data[:realm_roles_names].present?
        realm_roles = user_data[:realm_roles_names].map do |role_name|
          realm_role = find_realm_role(auth_server_url, realm, service, role_name)
          raise "Cannot find realm_role #{role_name}" if realm_role.blank?
        end

        if realm_roles.present?
          add_realm_roles_to_user!(auth_server_url, realm, service, user["id"], realm_roles)
        end
      end

      if user_data[:group_ids].present?
        user_data[:group_ids].each do |group_id|
          group = find_group(auth_server_url, realm, service, group_id)
          if group.present?
            add_group_to_user!(auth_server_url, realm, service, user["id"], group["id"])
          else
            raise "Cannot find group #{group_id}"
          end
        end
      end

      user
    end
  end

  # Levanta el bloqueo que el brute force protector de Keycloak le haya puesto a un usuario, y sólo ése.
  #
  # Keycloak bloquea de dos formas distintas según cómo esté configurado el realm, y cada una se levanta de una manera:
  #
  #   - Bloqueo temporal (realm sin permanent lockout, o antes de agotar los intentos): el usuario sigue con
  #     enabled: true y el bloqueo vive en el contador de fallos. Se levanta borrando ese contador.
  #   - Bloqueo permanente (realm con permanent lockout, al agotar los intentos): Keycloak pone enabled: false y marca
  #     el atributo disabledReason = permanentLockout. Borrar el contador no basta, porque el bloqueo ya no vive ahí.
  #     Se levanta con enabled: true, que de paso limpia los fallos.
  #
  # Un usuario deshabilitado a mano por un administrador NO lleva ese atributo, y este método lo respeta: devuelve
  # :disabled_by_admin sin tocar nada. Es la diferencia entre desbloquear a quien falló la contraseña y reactivar una
  # cuenta que alguien dio de baja a propósito.
  #
  # @return [Symbol] :temporary_lockout_cleared, :permanent_lockout_cleared o :disabled_by_admin
  def self.unlock_user!(configuration, auth_server_url, realm, client_id, client_secret, user_id)
    ClientService.execute(configuration, client_id, client_secret) do |service|
      user = find_user_by_id(auth_server_url, realm, service, user_id)
      raise(TeimasAuthenticationSystem::TeimasAuthenticationSystemError, "No existe el usuario #{user_id} en TeimasID") if user.blank?

      if user["enabled"] == false
        next :disabled_by_admin unless permanent_lockout?(user)

        # enabled: true limpia por sí solo los intentos fallidos y el atributo disabledReason.
        update_user!(auth_server_url, realm, service, user_id, { enabled: true })
        next :permanent_lockout_cleared
      end

      # El usuario está habilitado: sólo puede quedar un bloqueo temporal. El borrado es idempotente, así que no hace
      # falta consultar antes si hay fallos acumulados.
      delete_brute_force_failures!(auth_server_url, realm, service, user_id)
      :temporary_lockout_cleared
    end
  end

  # Junta los atributos dados con los que ya tiene el usuario de Keycloak con ese id y lo guarda. No busca por username
  # ni por email ni crea usuarios: si el id no existe, falla sin tocar nada.
  #
  # @return [Hash] El usuario de Keycloak tal como se ha guardado
  def self.update_user_attributes!(configuration, auth_server_url, realm, client_id, client_secret, user_id, attributes)
    ClientService.execute(configuration, client_id, client_secret) do |service|
      user = find_user_by_id(auth_server_url, realm, service, user_id)
      raise(TeimasAuthenticationSystem::TeimasAuthenticationSystemError, "No existe el usuario #{user_id} en TeimasID") if user.blank?

      user["attributes"] = (user["attributes"] || {}).merge(attributes)
      update_user!(auth_server_url, realm, service, user_id, user)
    end
  end

  # Pide a Keycloak que envíe al usuario su correo con el enlace para crear una contraseña nueva (required action
  # UPDATE_PASSWORD). La contraseña la elige el usuario en Keycloak; la aplicación nunca la ve. Necesita SMTP en el realm.
  # redirect_uri debe ser una URI de redirección válida del cliente: es a donde vuelve el usuario al terminar.
  def self.send_update_password_email!(configuration, auth_server_url, realm, client_id, client_secret, user_id, redirect_uri = nil)
    ClientService.execute(configuration, client_id, client_secret) do |service|
      headers = KEYCLOAK_JSON_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
      params = { client_id: client_id, redirect_uri: redirect_uri }.compact
      url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) +
            "users/#{user_id}/execute-actions-email?#{URI.encode_www_form(params)}"
      RestClient.put(url, JSON.generate(["UPDATE_PASSWORD"]), headers) do |response, request, result|
        response.return!
        true
      end
    end
  end

  # Quita todos los enlaces federados (identity providers) del usuario de Keycloak con ese id. Solo borra el enlace: el
  # usuario no se borra ni se deshabilita, así que conserva su historial y su acceso a otras aplicaciones, y el
  # siguiente login desde el IdP enlazará al usuario que tenga el correo que traiga. En un realm sin IdP no hay
  # enlaces y no se borra nada.
  #
  # @return [Array<String>] Los alias de los identity providers desenlazados; vacío si no había enlaces o el usuario no existe
  def self.remove_federated_identities!(configuration, auth_server_url, realm, client_id, client_secret, user_id)
    ClientService.execute(configuration, client_id, client_secret) do |service|
      identities = find_federated_identities(auth_server_url, realm, service, user_id) || []

      identities.filter_map do |identity|
        provider = identity["identityProvider"]
        next if provider.blank?

        delete_federated_identity!(auth_server_url, realm, service, user_id, provider)
        provider
      end
    end
  end

  private

  # Un bloqueo del brute force protector deja el atributo disabledReason = permanentLockout. Keycloak devuelve los
  # atributos como arrays de cadenas, de ahí el Array().
  def self.permanent_lockout?(user)
    reasons = Array(user.dig("attributes", "disabledReason"))
    reasons.any? { |reason| reason.to_s == PERMANENT_LOCKOUT_REASON }
  end

  def self.find_user_by_id(auth_server_url, realm, service, user_id)
    headers = KEYCLOAK_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) + "users/#{user_id}"

    RestClient.get(url, headers) do |response, request, result|
      next nil if response.code == 404

      response = response.return!
      response.body.present? ? JSON.parse(response.body) : nil
    end
  end

  # Enlaces federados del usuario. Devuelve nil si el usuario no existe; el resto de errores se propagan, porque un
  # fallo de permisos no puede confundirse con "no hay nada que desenlazar".
  def self.find_federated_identities(auth_server_url, realm, service, user_id)
    headers = KEYCLOAK_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) +
          "users/#{user_id}/federated-identity"

    RestClient.get(url, headers) do |response, request, result|
      next nil if response.code == 404

      response = response.return!
      response.body.present? ? JSON.parse(response.body) : []
    end
  end

  # Un 404 es que el enlace ya no existe (otra llamada u otro administrador lo quitó), que es lo que se busca.
  def self.delete_federated_identity!(auth_server_url, realm, service, user_id, provider)
    headers = KEYCLOAK_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) +
          "users/#{user_id}/federated-identity/#{ERB::Util.url_encode(provider)}"

    RestClient.delete(url, headers) do |response, request, result|
      response.return! unless response.code == 404
      true
    end
  end

  # Borra los intentos fallidos acumulados. Idempotente: si el usuario no tenía ninguno, Keycloak responde igualmente
  # 2xx, así que no hay nada que distinguir.
  def self.delete_brute_force_failures!(auth_server_url, realm, service, user_id)
    headers = KEYCLOAK_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) +
          "attack-detection/brute-force/users/#{user_id}"

    RestClient.delete(url, headers) do |response, request, result|
      response.return!
      true
    end
  end

  # Localiza al usuario que ya existe en Keycloak.
  #
  # Busca primero por username y, si no aparece, por email. El segundo intento es necesario porque en los realms con
  # "email como username" activado el valor indexado para búsqueda puede ser el username corto original aunque la API
  # devuelva el email en el campo username: la búsqueda estricta por username no encuentra al usuario, pero su email
  # sigue ocupado y crearlo de nuevo hace que Keycloak responda 409 Conflict.
  #
  # La búsqueda por email se hace también cuando username y email coinciden, porque ése es justamente el caso afectado
  # (el llamante habitual pasa el email como username).
  #
  # @return [Hash, nil] El usuario existente, o nil si no existe y por tanto hay que crearlo
  def self.find_existing_user(auth_server_url, realm, service, user_data)
    # Salvo que se indique, find_users buscara de forma estricta
    user = find_users(auth_server_url, realm, service, { :username => user_data[:username] }).try(:[], 0)
    return user if user.present?
    return nil if user_data[:email].blank?

    users_by_email = find_users(auth_server_url, realm, service, { :email => user_data[:email] })
    return nil if users_by_email.blank?

    if users_by_email.size > 1
      raise(TeimasAuthenticationSystem::AmbiguousKeycloakUserError.new(
        "Hay #{users_by_email.size} usuarios en Keycloak con el email #{user_data[:email]}, no se puede determinar cuál actualizar",
        user_data[:email],
        users_by_email.map { |found_user| found_user["id"] }
      ))
    end

    users_by_email[0]
  end

  def self.update_user!(auth_server_url, realm, service, user_id, user_data)
    headers = KEYCLOAK_JSON_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) + "users/#{user_id}"

    RestClient.put(url, JSON.generate(user_data), headers) do |response, request, result|
      response.return!
      user_data
    end
  end

  # Busca usuarios en Keycloak. Salvo que se indique lo contrario la búsqueda es estricta (exact).
  #
  # A diferencia del resto de buscadores, los errores se propagan a propósito: un fallo de red o de permisos (falta el
  # rol view-users) no puede confundirse con "el usuario no existe", porque quien busca antes de crear lo interpretaría
  # como vía libre para crear un usuario que ya existe.
  def self.find_users(auth_server_url, realm, service, search_params, imprecise_search = false)
    headers = KEYCLOAK_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) + "users/"

    search_params[:exact] = true unless imprecise_search

    if search_params.present?
      url = url + '?' + URI.encode_www_form(search_params)
    end

    RestClient.get(url, headers) do |response, request, result|
      response = response.return!
      response.body.present? ? JSON.parse(response.body) : nil
    end
  end

  def self.create_user!(auth_server_url, realm, service, user_data)
    headers = KEYCLOAK_JSON_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) + "users/"

    RestClient.post(url, JSON.generate(user_data), headers) do |response, request, result|
      response = response.return!
      if response.body.present?
        JSON.parse(response.body)
      else
        # Al crear un usuario, keycloak devuelve el id del elemento creado en la location.
        location = response.headers[:location]
        if location.blank?
          raise(TeimasAuthenticationSystem::KeycloakUserLocationMissingError.new(
            "Keycloak no devolvió la URL (Location) del usuario creado",
            user_data[:username],
            user_data[:email]
          ))
        end

        # Reconstruimos la URL con nuestro propio admin_base_url en vez de usar location tal
        # cual: si keycloak está detrás de un proxy mal configurado, location puede apuntar a
        # un host interno no accesible.
        user_id = location.to_s.split('/').last
        user_url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) + "users/#{user_id}"
        get_headers = KEYCLOAK_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})

        RestClient.get(user_url, get_headers) do |get_response, _get_request, _get_result|
          JSON.parse(get_response.return!.body)
        end
      end
    end
  end

  def self.reset_password!(auth_server_url, realm, service, user_id, credential_data)
    headers = KEYCLOAK_JSON_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) + "users/#{user_id}/reset-password/"
    RestClient.put(url, JSON.generate(credential_data), headers) do |response, request, result|
      response.return!
      true
    end
  end

  def self.find_clients(auth_server_url, realm, service, search_params)
    headers = KEYCLOAK_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) + "clients"

    if search_params.present?
      url = url + '?' + URI.encode_www_form(search_params)
    end

    RestClient.get(url, headers) do |response, request, result|
      response = response.return!
      response.body.present? ? JSON.parse(response.body) : nil
    end
  rescue StandardError => e
    Rails.logger.error("TeimasAuthenticationSystem::Keycloak::ManagementSystem: Error buscando clientes #{e.message}: #{e.backtrace.join("\n")}")
    nil
  end

  def self.find_client_role(auth_server_url, realm, service, client_id, role_name)
    headers = KEYCLOAK_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) + "clients/#{client_id}/roles/#{role_name}"

    RestClient.get(url, headers) do |response, request, result|
      response = response.return!
      response.body.present? ? JSON.parse(response.body): nil
    end
  rescue StandardError => e
    Rails.logger.error("TeimasAuthenticationSystem::Keycloak::ManagementSystem: Error buscando roles en el cliente #{e.message}: #{e.backtrace.join("\n")}")
    nil
  end

  def self.add_client_roles_to_user!(auth_server_url, realm, service, user_id, client_id, roles)
    headers = KEYCLOAK_JSON_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) + "users/#{user_id}/role-mappings/clients/#{client_id}"

    RestClient.post(url, JSON.generate(roles), headers) do |response, request, result|
      response.return!
      true
    end
  end

  def self.find_group(auth_server_url, realm, service, group_id)
    headers = KEYCLOAK_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) + "groups/#{group_id}"

    RestClient.get(url, headers) do |response, request, result|
      response = response.return!
      response.body.present? ? JSON.parse(response.body): nil
    end
  rescue StandardError => e
    Rails.logger.error("TeimasAuthenticationSystem::Keycloak::ManagementSystem: Error buscando grupos #{e.message}: #{e.backtrace.join("\n")}")
    nil
  end

  def self.add_group_to_user!(auth_server_url, realm, service, user_id, group_id)
    headers = KEYCLOAK_JSON_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) + "users/#{user_id}/groups/#{group_id}"
    RestClient.put(url, {}, headers) do |response, request, result|
      response.return!
      true
    end
  end

  def self.find_realm_role(auth_server_url, realm, service, role_name)
    headers = KEYCLOAK_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) + "roles/#{role_name}"
    RestClient.get(url, headers) do |response, request, result|
      response = response.return!
      response.body.present? ? JSON.parse(response.body) : nil
    end
  rescue StandardError => e
    Rails.logger.error("TeimasAuthenticationSystem::Keycloak::ManagementSystem: Error buscando roles #{e.message}: #{e.backtrace.join("\n")}")
    nil
  end

  def self.add_realm_roles_to_user!(auth_server_url, realm, service, user_id, roles)
    headers = KEYCLOAK_JSON_COMMON_HEADERS.merge({'Authorization' => "Bearer #{service.access_token}"})
    url = TeimasAuthenticationSystem::Keycloak::Base.admin_base_url(auth_server_url, realm) + "users/#{user_id}/role-mappings/realm"
    RestClient.post(url, JSON.generate(roles), headers) do |response, request, result|
      response.return!
      true
    end
  end

  # Cliente de conexión autogestionado que devuelve el servicio para acceder a la parte de gestión de Keycload y se
  # cierra automáticamente después de finalizar la comunicación con Keycloak
  class ClientService
    include TeimasAuthenticationSystem::Keycloak::Base

    attr_accessor :client_id, :client_secret, :configuration, :session_token

    def self.execute(configuration, client_id, client_secret, &block)
      service = ClientService.new(configuration, client_id, client_secret)
      service.open_connection!
      block.call(service)
    ensure
      service.close! if service.present?
    end

    def initialize(configuration, client_id, client_secret)
      self.client_id = client_id
      self.client_secret = client_secret
      self.configuration = configuration
    end

    def open_connection!
      payload = {
        'client_id' => client_id,
        'client_secret' => client_secret,
        'grant_type' => 'client_credentials',
        'scope' => TeimasAuthenticationSystem::Keycloak::ManagementSystem::SCOPE
      }

      result = TeimasAuthenticationSystem::Keycloak::Base.openid_request(configuration, 'token_endpoint', payload)
      self.session_token = JSON.parse(result)
    rescue RestClient::ExceptionWithResponse => err
      Rails.logger.error("TeimasAuthenticationSystem::Keycloak::ManagementSystem::ClientService Error inicializando cliente #{err.message}: #{err.backtrace.join("\n")}")
      raise(TeimasAuthenticationSystem::TeimasAuthenticationSystemError, "Error al inicializar conexión con TeimasID. Por favor revise los parametros de configuración de KeyCloak")
    end

    def access_token
      session_token["access_token"] if session_token.present?
    end

    def close!
      if session_token
        payload = {
          'client_id' => client_id,
          'client_secret' => client_secret,
        }
        payload['refresh_token'] = session_token["refresh_token"] if session_token["refresh_token"].present?

        TeimasAuthenticationSystem::Keycloak::Base.openid_request(configuration, 'end_session_endpoint', payload)
      end
    rescue RestClient::ExceptionWithResponse => err
      Rails.logger.error("TeimasAuthenticationSystem::Keycloak::ManagementSystem::ClientService Error cerrando session en cliente #{err.message}: #{err.backtrace.join("\n")}")
    end
  end

end