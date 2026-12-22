defmodule Wax.AttestationStatementFormat.PackedTest do
  use ExUnit.Case, async: true

  alias Wax.AttestationStatementFormat.Packed

  @auth_data %Wax.AuthenticatorData{
    rp_id_hash: <<0::256>>,
    flag_user_present: true,
    flag_user_verified: false,
    flag_backup_eligible: false,
    flag_credential_backed_up: false,
    flag_attested_credential_data: true,
    flag_extension_data_included: false,
    sign_count: 0,
    attested_credential_data: nil,
    raw_bytes: <<0::296>>
  }

  setup do
    challenge =
      Wax.Challenge.new(attestation: "direct", origin: "https://example.com", rp_id: :auto)

    %{challenge: challenge}
  end

  describe "verify/4 with an x5c certificate chain" do
    test "returns an error when the certificate list is empty", %{challenge: challenge} do
      att_stmt = %{"alg" => -7, "sig" => <<0>>, "x5c" => []}

      assert {:error, %Wax.AttestationVerificationError{type: :packed, reason: :invalid_cbor}} =
               Packed.verify(att_stmt, @auth_data, <<0::256>>, challenge)
    end

    test "returns an error when a certificate is not a binary", %{challenge: challenge} do
      att_stmt = %{"alg" => -7, "sig" => <<0>>, "x5c" => [42]}

      assert {:error, %Wax.AttestationVerificationError{type: :packed, reason: :invalid_cbor}} =
               Packed.verify(att_stmt, @auth_data, <<0::256>>, challenge)
    end
  end
end
