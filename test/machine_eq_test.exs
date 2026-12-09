defmodule MuroHttp.MachineEqTest do
  use ExUnit.Case, async: true

  alias MuroHttp.Json
  alias MuroHttp.Pipe
  alias MuroHttp.Query
  alias MuroHttp.Router

  # The generated *_eq_test.exs files skip every equation whose
  # normal form is a machine term (a U64, a word, or an integer
  # operation). Those skip comments stay. This module evaluates
  # the same closed equations by calling the generated Elixir.
  # star-allow-line is not in that skip list: sliceEq is a kernel
  # word, so the emitter drops the equation instead of skipping it.

  test "static-hit" do
    assert Router.staticEq("/foo", "/foo") == 1
  end

  test "static-slash" do
    assert Router.staticEq("/foo/", "/foo") == 0
  end

  test "static-case" do
    assert Router.staticEq("/Foo", "/foo") == 0
  end

  test "static-root" do
    assert Router.staticEq("/", "/") == 1
  end

  test "static-pct" do
    assert Router.staticEq("/a%2Fb", "/a%2Fb") == 1
  end

  test "static-pct-slash" do
    assert Router.staticEq("/a%2Fb", "/a/b") == 0
  end

  test "static-dbl" do
    assert Router.staticEq("//", "//") == 1
  end

  test "static-dbl-root" do
    assert Router.staticEq("//", "/") == 0
  end

  test "param-hit" do
    assert Router.oneParam("/p/42", "/p") == Router.pack(3, 2)
  end

  test "param-empty" do
    assert Router.oneParam("/p/", "/p") == 0
  end

  test "param-extra" do
    assert Router.oneParam("/p/42/x", "/p") == 0
  end

  test "param-wrong" do
    assert Router.oneParam("/q/1", "/p") == 0
  end

  test "param-bare" do
    assert Router.oneParam("/json", "/json") == 0
  end

  test "param-only-slash" do
    assert Router.oneParam("/json/", "/json") == 0
  end

  test "param-tail" do
    assert Router.oneParam("/json/1/extra", "/json") == 0
  end

  test "param-count" do
    assert Router.oneParam("/json/1", "/json") == Router.pack(6, 1)
  end

  test "star-suffix" do
    assert Router.starHit("/static/a", "/static") == Router.pack(7, 2)
  end

  test "star-exact" do
    assert Router.starHit("/static", "/static") == Router.pack(7, 0)
  end

  test "star-glue" do
    assert Router.starHit("/staticX", "/static") == 0
  end

  test "star-slash" do
    assert Router.starHit("/static/", "/static") == Router.pack(7, 1)
  end

  test "star-root" do
    assert Router.starHit("/", "") == Router.pack(0, 1)
  end

  test "star-root-a" do
    assert Router.starHit("/a", "") == Router.pack(0, 2)
  end

  test "star-root-dbl" do
    assert Router.starHit("//", "") == Router.pack(0, 2)
  end

  test "method-get" do
    assert Router.methodBit("GET") == Router.bitGet()
  end

  test "method-head" do
    assert Router.methodBit("HEAD") == Router.bitHead()
  end

  test "method-options" do
    assert Router.methodBit("OPTIONS") == Router.bitOptions()
  end

  test "method-lower" do
    assert Router.methodBit("get") == 0
  end

  test "method-post" do
    assert Router.methodBit("POST") == Router.bitPost()
  end

  test "mask-get" do
    assert Router.maskHead(Router.bitGet()) == Bitwise.bor(Router.bitGet(), Router.bitHead())
  end

  test "mask-post" do
    assert Router.maskHead(Router.bitPost()) == Router.bitPost()
  end

  test "mask-both" do
    assert Router.maskHead(Bitwise.bor(Router.bitGet(), Router.bitPost())) ==
             Bitwise.bor(Bitwise.bor(Router.bitGet(), Router.bitPost()), Router.bitHead())
  end

  test "admit-head" do
    assert Router.admit(Router.maskHead(Router.bitGet()), Router.bitHead()) == 1
  end

  test "admit-miss" do
    assert Router.admit(Router.bitGet(), Router.bitPost()) == 0
  end

  test "admit-zero" do
    assert Router.admit(Router.bitGet(), 0) == 0
  end

  test "status-ok" do
    assert Router.status(1, 1) == 0
  end

  test "status-method" do
    assert Router.status(1, 0) == 2
  end

  test "status-miss" do
    assert Router.status(0, 0) == 1
  end

  test "status-odd" do
    assert Router.status(0, 1) == 1
  end

  test "scan-static" do
    assert Router.hitCode(Router.scan("/foo", Router.bitGet(), <<1, 1, 1, 3, 102, 111, 111>>)) ==
             0
  end

  test "scan-static-ix" do
    assert Router.hitIndex(Router.scan("/foo", Router.bitGet(), <<1, 1, 1, 3, 102, 111, 111>>)) ==
             0
  end

  test "scan-static-allow" do
    assert Router.hitAllow(Router.scan("/foo", Router.bitGet(), <<1, 1, 1, 3, 102, 111, 111>>)) ==
             Router.bitGet()
  end

  test "scan-slash" do
    assert Router.hitCode(Router.scan("/foo/", Router.bitGet(), <<1, 1, 1, 3, 102, 111, 111>>)) ==
             1
  end

  test "scan-405" do
    assert Router.hitCode(Router.scan("/a", Router.bitHead(), <<1, 1, 1, 1, 97, 4, 1, 1, 1, 97>>)) ==
             2
  end

  test "scan-405-allow" do
    assert Router.hitAllow(
             Router.scan("/a", Router.bitHead(), <<1, 1, 1, 1, 97, 4, 1, 1, 1, 97>>)
           ) == Bitwise.bor(Router.bitGet(), Router.bitPost())
  end

  test "scan-405-ix" do
    assert Router.hitIndex(
             Router.scan("/a", Router.bitHead(), <<1, 1, 1, 1, 97, 4, 1, 1, 1, 97>>)
           ) == 0
  end

  test "scan-post" do
    assert Router.hitCode(Router.scan("/a", Router.bitPost(), <<1, 1, 1, 1, 97, 4, 1, 1, 1, 97>>)) ==
             0
  end

  test "scan-post-ix" do
    assert Router.hitIndex(
             Router.scan("/a", Router.bitPost(), <<1, 1, 1, 1, 97, 4, 1, 1, 1, 97>>)
           ) == 1
  end

  test "scan-get-first" do
    assert Router.hitIndex(Router.scan("/a", Router.bitGet(), <<1, 1, 1, 1, 97, 4, 1, 1, 1, 97>>)) ==
             0
  end

  test "scan-param" do
    assert Router.hitP0(
             Router.scan("/p/42", Router.bitGet(), <<1, 2, 1, 1, 112, 2, 2, 105, 100>>)
           ) == Router.oneParam("/p/42", "/p")
  end

  test "scan-param-n" do
    assert Router.hitN(Router.scan("/p/42", Router.bitGet(), <<1, 2, 1, 1, 112, 2, 2, 105, 100>>)) ==
             1
  end

  test "scan-star" do
    assert Router.hitP0(
             Router.scan(
               "/static/a",
               Router.bitGet(),
               <<1, 2, 1, 6, 115, 116, 97, 116, 105, 99, 3, 0>>
             )
           ) == Router.starHit("/static/a", "/static")
  end

  test "scan-star-exact" do
    assert Router.hitP0(
             Router.scan(
               "/static",
               Router.bitGet(),
               <<1, 2, 1, 6, 115, 116, 97, 116, 105, 99, 3, 0>>
             )
           ) == Router.starHit("/static", "/static")
  end

  test "scan-star-miss" do
    assert Router.hitCode(
             Router.scan(
               "/staticX",
               Router.bitGet(),
               <<1, 2, 1, 6, 115, 116, 97, 116, 105, 99, 3, 0>>
             )
           ) == 1
  end

  test "scan-root" do
    assert Router.hitCode(Router.scan("/", Router.bitGet(), <<1, 0>>)) == 0
  end

  test "star-host" do
    assert Router.starCode(0) == 1
  end

  test "star-over" do
    assert Router.starCode(1) == 0
  end

  test "star-status" do
    assert Router.starStatus() == 204
  end

  test "star-allow-line" do
    assert Router.starAllow() == "Allow: GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH\r\n"
  end

  test "star-ask" do
    assert Router.starAsk("OPTIONS", "*") == 1
  end

  test "star-ask-get" do
    assert Router.starAsk("GET", "*") == 0
  end

  test "star-ask-slash" do
    assert Router.starAsk("OPTIONS", "/") == 0
  end

  test "star-ask-starx" do
    assert Router.starAsk("OPTIONS", "*x") == 0
  end

  test "star-ask-lower" do
    assert Router.starAsk("options", "*") == 0
  end

  test "note-miss" do
    assert Router.decStop(Router.note(Router.decBlank(), 0, Router.bitGet(), 0)) == 0
  end

  test "note-hit-stop" do
    assert Router.decStop(Router.note(Router.decBlank(), 1, Router.bitGet(), 3)) == 1
  end

  test "note-hit-win" do
    assert Router.decWin(Router.note(Router.decBlank(), 1, Router.bitGet(), 3)) == 3
  end

  test "note-path-allow" do
    assert Router.decAllow(Router.note(Router.decBlank(), 2, Router.bitGet(), 0)) ==
             Router.bitGet()
  end

  test "note-path-stop" do
    assert Router.decStop(Router.note(Router.decBlank(), 2, Router.bitPost(), 1)) == 0
  end

  test "note-or" do
    assert Router.decAllow(
             Router.note(
               Router.note(Router.decBlank(), 2, Router.bitGet(), 0),
               2,
               Router.bitPost(),
               1
             )
           ) == Bitwise.bor(Router.bitGet(), Router.bitPost())
  end

  test "note-pix" do
    assert Router.decPix(
             Router.note(
               Router.note(Router.decBlank(), 2, Router.bitGet(), 0),
               2,
               Router.bitPost(),
               1
             )
           ) == 0
  end

  test "note-first-win" do
    assert Router.decWin(
             Router.note(
               Router.note(Router.decBlank(), 1, Router.bitGet(), 0),
               1,
               Router.bitPost(),
               1
             )
           ) == 0
  end

  test "note-later-allow" do
    assert Router.decAllow(
             Router.note(
               Router.note(Router.decBlank(), 1, Router.bitGet(), 0),
               2,
               Router.bitPost(),
               1
             )
           ) == Bitwise.bor(Router.bitGet(), Router.bitPost())
  end

  test "pipe-empty-act" do
    assert Pipe.stepAct(Pipe.enter(0)) == 1
  end

  test "pipe-empty-done" do
    assert Pipe.stepAct(Pipe.go(0, 1, 0, 0)) == 3
  end

  test "pipe-b0" do
    assert Pipe.stepIx(Pipe.enter(2)) == 0
  end

  test "pipe-b0-act" do
    assert Pipe.stepAct(Pipe.enter(2)) == 0
  end

  test "pipe-b1" do
    assert Pipe.stepIx(Pipe.go(2, 0, 0, 0)) == 1
  end

  test "pipe-b1-act" do
    assert Pipe.stepAct(Pipe.go(2, 0, 0, 0)) == 0
  end

  test "pipe-handler" do
    assert Pipe.stepAct(Pipe.go(2, 0, 1, 0)) == 1
  end

  test "pipe-after1" do
    assert Pipe.stepIx(Pipe.go(2, 1, 0, 0)) == 1
  end

  test "pipe-after1-act" do
    assert Pipe.stepAct(Pipe.go(2, 1, 0, 0)) == 2
  end

  test "pipe-after0" do
    assert Pipe.stepIx(Pipe.go(2, 2, 1, 0)) == 0
  end

  test "pipe-after0-act" do
    assert Pipe.stepAct(Pipe.go(2, 2, 1, 0)) == 2
  end

  test "pipe-done" do
    assert Pipe.stepAct(Pipe.go(2, 2, 0, 0)) == 3
  end

  test "pipe-stop-ignored" do
    assert Pipe.stepAct(Pipe.go(2, 1, 0, 1)) == 2
  end

  test "pipe-cut" do
    assert Pipe.stepAct(Pipe.go(3, 0, 1, 1)) == 2
  end

  test "pipe-cut-ix" do
    assert Pipe.stepIx(Pipe.go(3, 0, 1, 1)) == 1
  end

  test "pipe-cut-next" do
    assert Pipe.stepIx(Pipe.go(3, 2, 1, 0)) == 0
  end

  test "pipe-cut-done" do
    assert Pipe.stepAct(Pipe.go(3, 2, 0, 0)) == 3
  end

  test "q-a" do
    assert Query.qOk(Query.find("a=1&b=2", "a")) == 1
  end

  test "q-a-off" do
    assert Query.qOff(Query.find("a=1&b=2", "a")) == 2
  end

  test "q-a-len" do
    assert Query.qLen(Query.find("a=1&b=2", "a")) == 1
  end

  test "q-a-dup" do
    assert Query.qDup(Query.find("a=1&b=2", "a")) == 0
  end

  test "q-a-enc" do
    assert Query.qEnc(Query.find("a=1&b=2", "a")) == 0
  end

  test "q-a-bad" do
    assert Query.qBad(Query.find("a=1&b=2", "a")) == 0
  end

  test "q-b-off" do
    assert Query.qOff(Query.find("a=1&b=2", "b")) == 6
  end

  test "q-miss" do
    assert Query.qOk(Query.find("a=1&b=2", "c")) == 0
  end

  test "q-dup" do
    assert Query.qDup(Query.find("a=1&a=2", "a")) == 1
  end

  test "q-dup-off" do
    assert Query.qOff(Query.find("a=1&a=2", "a")) == 2
  end

  test "q-pct-enc" do
    assert Query.qEnc(Query.find("a=%31", "a")) == 1
  end

  test "q-pct-bad" do
    assert Query.qBad(Query.find("a=%31", "a")) == 0
  end

  test "q-pct-off" do
    assert Query.qOff(Query.find("a=%31", "a")) == 2
  end

  test "q-pct-len" do
    assert Query.qLen(Query.find("a=%31", "a")) == 3
  end

  test "q-cut" do
    assert Query.qBad(Query.find("a=%", "a")) == 1
  end

  test "q-zz" do
    assert Query.qBad(Query.find("a=%zz", "a")) == 1
  end

  test "q-key" do
    assert Query.qOk(Query.find("%61=x", "a")) == 1
  end

  test "q-key-off" do
    assert Query.qOff(Query.find("%61=x", "a")) == 4
  end

  test "q-key-len" do
    assert Query.qLen(Query.find("%61=x", "a")) == 1
  end

  test "q-plus" do
    assert Query.qEnc(Query.find("a=b+c", "a")) == 1
  end

  test "q-plus-len" do
    assert Query.qLen(Query.find("a=b+c", "a")) == 3
  end

  test "q-other-bad" do
    assert Query.qBad(Query.find("b=%&a=1", "a")) == 0
  end

  test "q-other-off" do
    assert Query.qOff(Query.find("b=%&a=1", "a")) == 6
  end

  test "q-plus-key" do
    assert Query.qOk(Query.find("a+b=1", "a b")) == 1
  end

  test "pct-31" do
    assert Query.pctByte(51, 49) == 49
  end

  test "pct-zz" do
    assert Query.pctByte(122, 122) == 256
  end

  test "exp-plus" do
    assert Query.expand(43) == 32
  end

  test "exp-A" do
    assert Query.expand(65) == 65
  end

  test "form-exact" do
    assert Query.formType("application/x-www-form-urlencoded") == 1
  end

  test "form-case" do
    assert Query.formType("Application/X-WWW-Form-Urlencoded") == 1
  end

  test "form-param" do
    assert Query.formType("application/x-www-form-urlencoded; charset=UTF-8") == 1
  end

  test "form-ows" do
    assert Query.formType("application/x-www-form-urlencoded ;charset=UTF-8") == 1
  end

  test "form-json" do
    assert Query.formType("application/json") == 0
  end

  test "form-longer" do
    assert Query.formType("application/x-www-form-urlencoded-extra") == 0
  end

  test "form-junk" do
    assert Query.formType("application/x-www-form-urlencoded    junk") == 0
  end

  test "form-empty" do
    assert Query.formType("") == 0
  end

  test "j-null" do
    assert Json.ok("null") == 1
  end

  test "j-true" do
    assert Json.ok("true") == 1
  end

  test "j-false" do
    assert Json.ok("false") == 1
  end

  test "j-zero" do
    assert Json.ok("0") == 1
  end

  test "j-one" do
    assert Json.ok("1") == 1
  end

  test "j-neg" do
    assert Json.ok("-1") == 1
  end

  test "j-neg0" do
    assert Json.ok("-0") == 1
  end

  test "j-frac" do
    assert Json.ok("1.5") == 1
  end

  test "j-exp" do
    assert Json.ok("1e2") == 1
  end

  test "j-exp-sign" do
    assert Json.ok("1e+2") == 1
  end

  test "j-empty-str" do
    assert Json.ok(<<34, 34>>) == 1
  end

  test "j-str" do
    assert Json.ok(<<34, 97, 34>>) == 1
  end

  test "j-esc" do
    assert Json.ok(<<34, 92, 110, 34>>) == 1
  end

  test "j-u" do
    assert Json.ok(<<34, 92, 117, 48, 48, 52, 49, 34>>) == 1
  end

  test "j-obj" do
    assert Json.ok("{}") == 1
  end

  test "j-arr" do
    assert Json.ok("[]") == 1
  end

  test "j-obj-one" do
    assert Json.ok(<<123, 34, 97, 34, 58, 49, 125>>) == 1
  end

  test "j-arr-two" do
    assert Json.ok("[1,2]") == 1
  end

  test "j-empty" do
    assert Json.ok("") == 0
  end

  test "j-nul" do
    assert Json.ok("nul") == 0
  end

  test "j-open" do
    assert Json.ok("{") == 0
  end

  test "j-trail" do
    assert Json.ok("[1,]") == 0
  end

  test "j-key" do
    assert Json.ok(<<123, 34, 97, 34, 125>>) == 0
  end

  test "j-lead" do
    assert Json.ok("01") == 0
  end

  test "j-minus" do
    assert Json.ok("-") == 0
  end

  test "j-sur" do
    assert Json.ok(<<34, 92, 117, 68, 56, 48, 48, 34>>) == 0
  end

  test "j-two" do
    assert Json.ok("1 2") == 0
  end

  test "j-obj-trail" do
    assert Json.ok(<<123, 34, 97, 34, 58, 49, 44, 125>>) == 0
  end

  test "j-dot" do
    assert Json.ok(".1") == 0
  end

  test "j-dot-end" do
    assert Json.ok("1.") == 0
  end

  test "j-true-case" do
    assert Json.ok("True") == 0
  end

  test "j-depth-32" do
    assert Json.ok("[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]") == 1
  end

  test "j-depth-33" do
    assert Json.ok("[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]") == 0
  end
end
