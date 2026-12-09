"""Interface web (Streamlit). Não registra nem persiste as URLs informadas (RNF06)."""
import os
import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).parent / "src"))
from phishdet import ui_text as T                                  # noqa: E402
from phishdet.classify import ModelUnavailable, NotAssessable, classify, load_bundle  # noqa: E402
from phishdet.features import InvalidURL                            # noqa: E402

MODEL_PATH = os.environ.get("PHISHDET_MODEL", str(Path(__file__).parent / "models" / "model.joblib"))

st.set_page_config(page_title=T.TITLE, page_icon="🛡️", layout="centered")


@st.cache_resource(show_spinner=False)
def get_bundle(path: str):
    return load_bundle(path)          # carregado uma única vez (CT-I10)


def render_result(res):
    if res.is_phishing:
        st.error(f"**{T.PHISHING_TITLE}**\n\n{T.PHISHING_BODY}")
    else:
        st.success(f"**{T.LEGIT_TITLE}**\n\n{T.LEGIT_BODY}")
    st.caption(T.CONFIDENCE.format(pct=res.confidence * 100))
    st.markdown(f"**{T.FACTORS_TITLE}**")
    for f in res.factors:
        st.markdown(f"- {f}")


tab_analyze, tab_about = st.tabs([T.TAB_ANALYZE, T.TAB_ABOUT])

with tab_analyze:
    st.title(T.TITLE)
    st.write(T.SUBTITLE)
    st.warning(T.ML_WARNING)
    try:
        bundle = get_bundle(MODEL_PATH)
    except ModelUnavailable:
        st.error(T.MODEL_UNAVAILABLE)
        bundle = None
    url = st.text_input(T.INPUT_LABEL, placeholder=T.INPUT_PLACEHOLDER)
    if st.button(T.BUTTON, type="primary", disabled=bundle is None):
        try:
            render_result(classify(url, bundle))
        except InvalidURL as e:
            st.info(str(e))
        except NotAssessable:
            st.warning(f"**{T.PLATFORM_TITLE}**\n\n{T.PLATFORM_BODY}")
        except Exception:
            st.error(T.UNEXPECTED_ERROR)      # sem rastreamento técnico para o usuário (CT-U16)

with tab_about:
    st.markdown(T.ABOUT_MD)
