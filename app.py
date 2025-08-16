import streamlit as st
import pandas as pd
import plotly.express as px

import folium
import geopandas as gpd
from folium.plugins import MarkerCluster
import streamlit.components.v1 as components

# Function to create geo map
def create_geo_map(data):
    # Create a map centered on a global point (you can adjust the coordinates if needed)
    m = folium.Map(location=[20.0, 0.0], zoom_start=2)

    # Add a MarkerCluster to group the dots
    marker_cluster = MarkerCluster().add_to(m)

    # Loop through the data and add a marker for each login attempt
    for index, row in data.iterrows():
        # Default location (you can adjust based on country)
        lat, lon = 0, 0
        
        # Here, you can use a country-to-lat-lon lookup. For simplicity, we'll just assign a placeholder.
        # You can improve this by using an external API to get the lat-lon based on the country or IP.
        # For now, let's assume we have the 'country' in the data.
        country = row['country']

        # You can use Geopandas to find coordinates for countries (or use a different API for lat/lon)
        try:
            # Use Geopandas world map for country geometries
            world = gpd.read_file(gpd.datasets.get_path('naturalearth_lowres'))
            country_data = world[world.name == country]

            # Get the centroid of the country to mark the login point
            if not country_data.empty:
                lat, lon = country_data.geometry.centroid.y.iloc[0], country_data.geometry.centroid.x.iloc[0]
            
        except Exception as e:
            print(f"Error getting coordinates for {country}: {e}")

        # Color based on the login tag (Safe vs Malicious)
        if row['login_tag'] == 'Malicious':
            color = 'red'
        else:
            color = 'green'

        # Add a marker for the login attempt
        folium.CircleMarker(
            location=[lat, lon],
            radius=6,
            color=color,
            fill=True,
            fill_color=color,
            fill_opacity=0.7,
            popup=f"{row['ip_address']} - {row['login_tag']}",
        ).add_to(marker_cluster)

    return m


# Title
st.title("🔐 Malicious Login Detection Web App")

# Sidebar
st.sidebar.header("Upload Login Data")
uploaded_file = st.sidebar.file_uploader("Choose a CSV file", type="csv")

# Processing the uploaded file
if uploaded_file is not None:
    df = pd.read_csv(uploaded_file)
    st.success("✅ File uploaded successfully!")
    st.subheader("Uploaded Login Data")
    st.dataframe(df, use_container_width=True)

    # Detection Logic (Simple Rule-based)
    trusted_countries = ['US', 'IN', 'UK']
    suspicious_devices = ['Unknown Device']

    def detect_malicious(row):
        if row['country'] not in trusted_countries:
            return "Malicious"
        elif row['device'] in suspicious_devices:
            return "Malicious"
        elif int(row['login_time'].split(":")[0]) < 6 or int(row['login_time'].split(":")[0]) > 22:
            return "Malicious"
        else:
            return "Safe"

    # Apply the detection logic
    df['login_tag'] = df.apply(detect_malicious, axis=1)

    st.subheader("🔎 Detection Results")
    st.dataframe(df[['ip_address', 'country', 'login_time', 'device', 'login_tag']], use_container_width=True)

    # Show Chart
    st.subheader("📊 Malicious vs Safe Login Distribution")
    fig = px.pie(df, names='login_tag', title='Login Status Distribution')
    st.plotly_chart(fig)

    st.subheader("🌍 Malicious Logins by Country")
    malicious_df = df[df['login_tag'] == 'Malicious']
    if not malicious_df.empty:
        fig2 = px.histogram(malicious_df, x='country', color='country', title='Malicious Logins by Country')
        st.plotly_chart(fig2)
    else:
        st.info("No malicious logins detected!")

    # Download malicious data
    st.subheader("⬇️ Download Malicious Logins (optional)")
    malicious_download = malicious_df.to_csv(index=False).encode('utf-8')
    st.download_button(
        "Download CSV",
        malicious_download,
        "malicious_logins.csv",
        "text/csv",
        key='download-csv'
    )

    # Map display
    if st.button('Show Geo-Location Map'):
        # Generate the map
        map_object = create_geo_map(df)

        # Render the map in Streamlit
        st.markdown("### Login Locations on World Map")
        st.components.v1.html(map_object._repr_html_(), height=500)

else:
    st.warning("👈 Please upload a CSV file to continue.")
