## Project description

cashttpd is a developer-focused local web server for running a project directory as a website without setting up a full production web-server stack.

## Project variables

project_name: cashttpd
project_org: casapps
internal_name: cashttpd
internal_org: casapps

## Business logic

- Serve local project content over HTTP and HTTPS for development and preview.
- Support modern HTTP versions, common static-site behavior, and familiar Apache-style access and rewrite configuration compatibility.
- Support CGI and execution of scripts through interpreters available on the host.
- Provide useful local diagnostics and development-server proxying.
- This project is a development convenience server and is not intended to replace a production web server.
