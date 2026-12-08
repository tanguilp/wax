defmodule Wax.ChallengeTest do
  use ExUnit.Case, async: true

  alias Wax.Challenge

  describe "new/1" do
    test "generates bytes" do
      challenge = Challenge.new([])

      assert byte_size(challenge.bytes) == 32
    end

    test "does not override bytes when provided as an option" do
      challenge = Challenge.new(bytes: "abcd")

      assert challenge.bytes == "abcd"
    end
  end
end

defmodule Wax.ChallengeEnvTest do
  # Not async: modifies the :wax_ application environment
  use ExUnit.Case, async: false

  setup do
    previous = Application.get_env(:wax_, :allowed_cose_algs)

    on_exit(fn ->
      if previous == nil,
        do: Application.delete_env(:wax_, :allowed_cose_algs),
        else: Application.put_env(:wax_, :allowed_cose_algs, previous)
    end)
  end

  test "allowed_cose_algs is read from the application environment" do
    Application.put_env(:wax_, :allowed_cose_algs, [-7])

    challenge = Wax.Challenge.new(origin: "https://example.com", rp_id: :auto)

    assert challenge.allowed_cose_algs == [-7]
  end

  test "allowed_cose_algs option overrides the application environment" do
    Application.put_env(:wax_, :allowed_cose_algs, [-7])

    challenge =
      Wax.Challenge.new(origin: "https://example.com", rp_id: :auto, allowed_cose_algs: [-257])

    assert challenge.allowed_cose_algs == [-257]
  end
end
