import streamlit as st
from engine import analyze_incident

st.set_page_config(page_title="Sentinel-Lite", page_icon="🛡️", layout="wide")

st.title("🛡️ Sentinel-Lite")
st.caption("Privacy-first security incident triage")
st.success("Local inference | Qwen3-1.7B | QLoRA | Q4_K_M")

st.warning("Do not enter actual passwords, tokens or authentication codes.")

incident = st.text_area("Incident report", height=150)

conditions = {
    "widespread_confirmed_harm": "Confirmed widespread harm",
    "confirmed_sensitive_exposure": "Confirmed sensitive data exposure",
    "confirmed_compromise": "Confirmed compromise",
    "authentication_secret_disclosed": "Authentication secret disclosed",
    "sensitive_or_unlocked_device_lost": "Sensitive or unlocked device lost",
    "unresolved_device_loss": "Unresolved device loss",
    "credible_unresolved_concern": "Credible unresolved concern",
    "prevented_incident": "Incident prevented before compromise"
}

with st.sidebar:
    st.header("Verified evidence")
    st.caption("Select only facts verified by the analyst.")
    evidence = {key: st.checkbox(label) for key, label in conditions.items()}

if st.button("Analyze incident", type="primary") and incident.strip():
    try:
        with st.spinner("Analyzing locally..."):
            result = analyze_incident(incident, evidence)

        report = result["model_report"]
        policy = result["policy_decision"]

        a, b, c = st.columns(3)
        a.metric("Category", report["category"].replace("_", " ").title())
        b.metric("AI severity", report["severity"].upper())
        c.metric("Policy severity", policy["severity"].upper())

        if policy["escalation_required"]:
            st.error("Escalation recommended")
        else:
            st.info("Human review required")

        if report["severity"] != policy["severity"]:
            st.warning("AI and policy disagree. Analyst verification required.")

        st.subheader("Incident summary")
        st.text(report["incident_summary"])

        st.subheader("Observed impact")
        st.text(report["observed_impact"])

        st.subheader("Affected assets")
        for asset in report["affected_assets"]:
            st.text(asset)
            if asset.casefold() not in incident.casefold():
                st.warning("Asset not explicitly matched. Verify manually.")

        st.subheader("Recommended actions")
        for action in report["recommended_actions"]:
            st.text(action)

        st.subheader("Policy explanation")
        st.text(policy["policy_reason"].replace("_", " "))

        with st.expander("Raw AI output - unverified"):
            st.json(report)

        st.caption("Decision support only. No automated response actions.")

    except Exception:
        st.error("Analysis failed. Manual review required.")
