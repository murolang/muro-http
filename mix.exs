defmodule MuroHttp.MixProject do
  use Mix.Project

  def project do
    [
      app: :muro_http,
      version: "0.3.6",
      elixir: "~> 1.15",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      description:
        "A Muro HTTP/1.1 and HTTP/2 library. The books and the C host dispatch to a handler. Opt-in HTTPS uses OpenSSL. The challenge server is an example.",
      package: package()
    ]
  end

  def application do
    [
      extra_applications: [:logger, :ssl, :public_key]
    ]
  end

  defp deps do
    [
      {:muro, "~> 0.28.9"}
    ]
  end

  defp package do
    [
      licenses: ["MIT"],
      links: %{"GitHub" => "https://github.com/murolang/muro-http"},
      files: ~w(
        lib
        priv/muro
        c
        examples
        mix.exs
        muro.exs
        Makefile
        README.md
        LICENSE
        CHANGELOG.md
        GAPS.md
        .formatter.exs
      )
    ]
  end
end
