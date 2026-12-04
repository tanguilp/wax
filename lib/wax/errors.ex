defmodule Wax.ExpiredChallengeError do
  defexception message: "Challenge has expired"
end

defmodule Wax.InvalidClientDataError do
  defexception [:reason]

  @impl true
  def message(%{reason: reason}) do
    "Invalid client data (reason: #{inspect(reason)})"
  end
end

defmodule Wax.InvalidCBORError do
  defexception message: "Invalid CBOR"
end

defmodule Wax.InvalidAuthenticatorDataError do
  defexception message: "Invalid authenticator data"
end

defmodule Wax.UnsupportedAttestationFormatError do
  defexception message: "Unsupported attestation format"
end

defmodule Wax.UntrustedAttestationTypeError do
  defexception [:type, :challenge]

  @impl true
  def message(%{type: type, challenge: challenge}) do
    "Untrusted attesation type #{type}, supported types are: " <>
      "#{inspect(challenge.trusted_attestation_types)}"
  end
end

defmodule Wax.CoseAlgNotAllowedError do
  @moduledoc """
  Returned when a credential public key uses a COSE algorithm that is not in the
  challenge's `allowed_cose_algs`

  `alg` is the refused algorithm, or `nil` when the key has no algorithm.
  """

  defexception [:alg, :allowed_algs]

  @type t :: %__MODULE__{
          alg: Wax.CoseKey.cose_alg() | nil,
          allowed_algs: [Wax.CoseKey.cose_alg()]
        }

  @impl true
  def message(%{alg: nil, allowed_algs: allowed_algs}) do
    "Credential public key has no COSE algorithm, allowed algorithms are: " <>
      inspect(allowed_algs)
  end

  def message(%{alg: alg, allowed_algs: allowed_algs}) do
    "COSE algorithm #{alg} is not allowed, allowed algorithms are: #{inspect(allowed_algs)}"
  end
end

defmodule Wax.InvalidSignatureError do
  defexception message: "Invalid signature"
end

defmodule Wax.UnsupportedSignatureAlgorithmError do
  defexception message: "Unsupported signature algorithm used"
end

defmodule Wax.AttestationVerificationError do
  defexception [:type, :reason]

  @type t :: %__MODULE__{
          type: Wax.Attestation.statement_format(),
          reason: atom()
        }

  @impl true
  def message(%{type: type, reason: reason}) do
    "Failed to verify attestation of type #{type} (reason: #{reason})"
  end
end

defmodule Wax.MetadataStatementNotFoundError do
  defexception message: "Authenticator metadata was not found"
end

defmodule Wax.AuthenticatorStatusNotAcceptableError do
  defexception [:status]

  @impl true
  def message(%{status: status}) do
    """
    Authenticator was not accepted. Its security might have been broken,
    or he's not sufficiently certified yet. Rejected status: #{status}
    """
  end
end
