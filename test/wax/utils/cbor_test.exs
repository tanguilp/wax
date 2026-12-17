defmodule Wax.Utils.CBORTest do
  use ExUnit.Case, async: true

  alias Wax.Utils.CBOR, as: WaxCBOR

  test "turns byte strings into binaries" do
    cbor = CBOR.encode(%{"key" => %CBOR.Tag{tag: :bytes, value: <<1, 2, 3>>}})

    assert {:ok, %{"key" => <<1, 2, 3>>}, ""} = WaxCBOR.decode(cbor)
  end

  test "keeps a tagged value it does not convert instead of raising" do
    # Tag 6 (unassigned), tag 1 (epoch date time, decoded to a DateTime) and tag 32 (URI,
    # decoded to a URI) all decode to structs
    for cbor <- [<<0xC6, 0x01>>, <<0xC1, 0x01>>, <<0xD8, 0x20, 0x61, ?a>>] do
      assert {:ok, value, ""} = WaxCBOR.decode(cbor)
      assert is_struct(value)
    end
  end

  test "keeps a tagged value nested in a map instead of raising" do
    cbor = CBOR.encode(%{"key" => %CBOR.Tag{tag: 6, value: 1}})

    assert {:ok, %{"key" => %CBOR.Tag{tag: 6, value: 1}}, ""} = WaxCBOR.decode(cbor)
  end
end
