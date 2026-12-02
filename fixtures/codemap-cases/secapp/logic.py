"""危険な呼び出しを持たない、名前にセキュリティ語を含む関数（論理の欠陥の確認用。AL-062）。"""

import hmac


def verify_signature(expected, given):  # MARK:rel-verify
    return expected == given


def is_safe_redirect_url(target):  # MARK:rel-redirect
    return target.startswith("/")


class SessionStore:
    def check_auth_token(self, token):  # MARK:rel-token
        return hmac.compare_digest(token, self.token)


def format_title(text):  # MARK:rel-none
    return text.title()
