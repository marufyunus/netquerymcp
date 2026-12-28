# Contributing

Bug reports, ideas and pull requests are welcome.

```console
git clone https://github.com/marufyunus/netquerymcp
cd netquerymcp
go vet ./...
sudo env PATH="$PATH" go test ./...
```

Some tests build small networks out of namespaces, so they need Linux, root, `nsenter` and `nft`. One uses the official MCP client:
`pip install "mcp>=2"`. Tests that lack something are skipped.

A few ground rules:

- Test a service the way a real client uses it, and say why it fails, not only that it does.
- Every cause needs a test with a server that has exactly this problem.
- If two causes look the same from outside, name both.
- An agent reads the answers. Keep them short, in plain words, and with a next step.
- No test may change anything, and none may take free-form commands or packets.
- Secrets never get into an answer, an error or the log.
- Only the standard library.
- After a change to a tool, run `UPDATE=1 go test -run TestReference .` to write `docs/tests.md` again.
- Submit only work you have the right to license under Apache 2.0.
