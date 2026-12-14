"""A fake Acronis Cyber Protect Cloud behind `httpx.MockTransport`. Fictitious data only."""

import httpx

BASE = "https://us5-cloud.acronis.com"
SECRET = "s3cr3t-value-never-logged"


class FakeAcronis:
    """Answers like Acronis; `routes` maps a path to a list of responses served in turn."""

    def __init__(self, routes=None, token_status=200, expires_on=10_000.0):
        self.routes = {k: list(v) for k, v in (routes or {}).items()}
        self.token_status = token_status
        self.expires_on = expires_on
        self.requests = []
        self.tokens_issued = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path == "/api/2/idp/token":
            if self.token_status != 200:
                return httpx.Response(self.token_status, json={"error": f"bad client {SECRET}"})
            self.tokens_issued += 1
            return httpx.Response(200, json={"access_token": f"tok-{self.tokens_issued}", "expires_on": self.expires_on})
        answers = self.routes.get(request.url.path)
        if not answers:
            return httpx.Response(404, json={"error": "not found"})
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
        return answer(request) if callable(answer) else answer

    def gets(self, path):
        return [r for r in self.requests if r.url.path == path]
