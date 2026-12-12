"""Trusted local consent broker tests."""
import unittest

from nativerelay.privacy.consent import TrustedLocalConsentBroker
from nativerelay.privacy.grants import (
    ConsumerIdentity,
    NetworkIdentityRequest,
)


IDENTITY = ConsumerIdentity(
    consumer_id="app:test", pid=42, user_id="uid:1000",
    executable="/usr/bin/test-app", executable_sha256="c" * 64,
    process_instance="boot:test/pid:42/start:99",
)


class IdentityProvider:
    def __init__(self, identity=IDENTITY):
        self.identity = identity

    def identify(self):
        return self.identity


class Presenter:
    def __init__(self, result=True):
        self.result = result
        self.calls = []

    def present(self, identity, request):
        self.calls.append((identity, request))
        return self.result


class TrustedLocalConsentBrokerTests(unittest.TestCase):
    def setUp(self):
        self.request = NetworkIdentityRequest(kinds=frozenset({"ip"}))

    def test_missing_presenter_denies(self):
        broker = TrustedLocalConsentBroker(
            identity_provider=IdentityProvider(), presenter=None
        )
        self.assertFalse(broker.request_consent(IDENTITY, self.request).approved)

    def test_explicit_user_approval_is_bound_to_exact_request(self):
        presenter = Presenter(True)
        broker = TrustedLocalConsentBroker(
            identity_provider=IdentityProvider(), presenter=presenter
        )
        decision = broker.request_consent(IDENTITY, self.request)
        self.assertTrue(decision.approved)
        self.assertEqual(decision.identity, IDENTITY)
        self.assertEqual(decision.request, self.request)
        self.assertEqual(presenter.calls, [(IDENTITY, self.request)])

    def test_user_rejection_denies(self):
        broker = TrustedLocalConsentBroker(
            identity_provider=IdentityProvider(), presenter=Presenter(False)
        )
        self.assertFalse(broker.request_consent(IDENTITY, self.request).approved)

    def test_identity_mismatch_never_prompts(self):
        other = ConsumerIdentity(
            consumer_id="app:other", pid=43, user_id="uid:1000",
            executable="/usr/bin/other", executable_sha256="d" * 64,
            process_instance="boot:test/pid:43/start:100",
        )
        presenter = Presenter(True)
        broker = TrustedLocalConsentBroker(
            identity_provider=IdentityProvider(other), presenter=presenter
        )
        self.assertFalse(broker.request_consent(IDENTITY, self.request).approved)
        self.assertEqual(presenter.calls, [])

    def test_presenter_error_denies(self):
        class BrokenPresenter:
            def present(self, identity, request):
                raise RuntimeError("UI unavailable")
        broker = TrustedLocalConsentBroker(
            identity_provider=IdentityProvider(), presenter=BrokenPresenter()
        )
        self.assertFalse(broker.request_consent(IDENTITY, self.request).approved)


    def test_peer_is_revalidated_after_user_interaction(self):
        other = ConsumerIdentity(
            consumer_id="app:reused", pid=43, user_id="uid:1000",
            executable="/usr/bin/reused", executable_sha256="d" * 64,
            process_instance="boot:test/pid:43/start:101",
        )
        class ChangingIdentityProvider:
            def __init__(self):
                self.calls = 0
            def identify(self):
                self.calls += 1
                return IDENTITY if self.calls == 1 else other

        presenter = Presenter(True)
        provider = ChangingIdentityProvider()
        broker = TrustedLocalConsentBroker(identity_provider=provider, presenter=presenter)
        decision = broker.request_consent(IDENTITY, self.request)
        self.assertFalse(decision.approved)
        self.assertEqual(provider.calls, 2)
        self.assertEqual(len(presenter.calls), 1)

    def test_identity_provider_failure_after_prompt_denies(self):
        class ExitingPeerProvider:
            def __init__(self):
                self.calls = 0
            def identify(self):
                self.calls += 1
                if self.calls == 1:
                    return IDENTITY
                raise OSError("peer exited")

        broker = TrustedLocalConsentBroker(
            identity_provider=ExitingPeerProvider(), presenter=Presenter(True)
        )
        self.assertFalse(broker.request_consent(IDENTITY, self.request).approved)

    def test_non_boolean_presenter_result_denies(self):
        broker = TrustedLocalConsentBroker(
            identity_provider=IdentityProvider(), presenter=type(
                "BadPresenter", (), {"present": lambda self, identity, request: "yes"}
            )()
        )
        self.assertFalse(broker.request_consent(IDENTITY, self.request).approved)


if __name__ == "__main__":
    unittest.main()
