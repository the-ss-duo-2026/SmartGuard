
import streamlit as st


def apply_smartguard_theme():

    st.markdown(
        """
        <style>

        /* Main application */
        .stApp {
            background: #F4F7FB;
            color: #172033;
        }

        /* Main content width and spacing */
        .block-container {
            max-width: 1450px;
            padding-top: 2rem;
            padding-bottom: 3rem;
        }

        /* Main headings */
        h1, h2, h3 {
            color: #101B2D;
            font-weight: 700;
        }

        h1 {
            letter-spacing: -1px;
        }

        /* Paragraphs */
        p, label, .stMarkdown {
            color: #344256;
        }

        /* Buttons */
        .stButton > button {
            background: #0F766E;
            color: white;
            border: none;
            border-radius: 9px;
            padding: 0.55rem 1.2rem;
            font-weight: 600;
            transition: 0.2s ease;
        }

        .stButton > button:hover {
            background: #115E59;
            color: white;
            border: none;
        }

        /* Text areas */
        .stTextArea textarea {
            background: #FFFFFF;
            border: 1px solid #D7E0EA;
            border-radius: 10px;
            color: #172033;
            font-family: monospace;
        }

        /* File uploader */
        [data-testid="stFileUploader"] {
            background: #FFFFFF;
            border: 1px dashed #9AAFC2;
            border-radius: 12px;
            padding: 1rem;
        }

        /* Metric cards */
        [data-testid="stMetric"] {
            background: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 12px;
            padding: 16px;
            box-shadow: 0 2px 8px rgba(15, 23, 42, 0.04);
        }

        /* Expanders */
        [data-testid="stExpander"] {
            background: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 10px;
        }

        /* Dataframes */
        [data-testid="stDataFrame"] {
            border: 1px solid #E2E8F0;
            border-radius: 10px;
            overflow: hidden;
        }

        /* Dividers */
        hr {
            border-color: #DCE5EF;
        }

        /* Alerts */
        [data-testid="stAlert"] {
            border-radius: 10px;
        }

        /* Sidebar */
        [data-testid="stSidebar"] {
            background: #101B2D;
        }

        [data-testid="stSidebar"] * {
            color: #E2E8F0;
        }

        /* Captions */
        .stCaption {
            color: #64748B;
        }

        </style>
        """,
        unsafe_allow_html=True
    )
