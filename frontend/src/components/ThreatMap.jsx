import { useEffect, useRef } from 'react'
import { MapContainer, TileLayer, Marker, Popup, useMap } from 'react-leaflet'
import L from 'leaflet'
import 'leaflet/dist/leaflet.css'

// Loaded only when there are geo-located IPs (see ThreatIntelView), so Leaflet is not in the main chunk.
const DEFAULT_ICON = L.divIcon({
  className: 'custom-marker',
  html: '<div class="marker-dot"></div>',
  iconSize: [16, 16],
  iconAnchor: [8, 8],
  popupAnchor: [0, -10],
})

export default function ThreatMap({ geoIps }) {
  const located = geoIps.filter(ip => ip.latitude != null && ip.longitude != null)
  return (
    <MapContainer
      center={[20, 0]}
      zoom={2}
      scrollWheelZoom={true}
      style={{ width: '100%', height: '100%', minHeight: '300px' }}
      zoomControl={false}
    >
      <TileLayer
        attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>'
        url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
      />
      <MapBoundsUpdater markers={located} />
      {located.map((ip, idx) => (
        <Marker key={idx} position={[ip.latitude, ip.longitude]} icon={DEFAULT_ICON}>
          <Popup>
            <strong>{ip.ip}</strong><br />
            {ip.country}
            {ip.isp && <><br />{ip.isp}</>}
          </Popup>
        </Marker>
      ))}
    </MapContainer>
  )
}

function MapBoundsUpdater({ markers }) {
  const map = useMap()
  const fitted = useRef(false)

  useEffect(() => {
    if (markers.length === 0 || fitted.current) return
    const bounds = L.latLngBounds(markers.map(m => [m.latitude, m.longitude]))
    if (bounds.isValid()) {
      map.fitBounds(bounds, { padding: [60, 60], maxZoom: 10 })
      fitted.current = true
    }
  }, [markers, map])

  return null
}
