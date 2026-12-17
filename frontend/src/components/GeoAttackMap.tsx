import React from "react";
import { CircleMarker, MapContainer, Popup, TileLayer } from "react-leaflet";
import type { GeoIncidentMarker } from "../types/api";

interface Props {
  markers: GeoIncidentMarker[];
}

export const GeoAttackMap: React.FC<Props> = ({ markers }) => {
  return (
    <div className="editorial-card p-4 flex flex-col h-full">
      <div className="flex items-center justify-between border-b border-editorial pb-3 mb-3">
        <div>
          <p className="editorial-label text-slatewarm">Synthetic Telemetry</p>
          <h3 className="font-serif text-xl font-bold text-charcoal">
            Attacker Origin Map
          </h3>
        </div>
        <span className="editorial-label text-slatewarm border border-editorial px-2 py-1">
          {markers.length} Active Pin{markers.length === 1 ? "" : "s"}
        </span>
      </div>

      <div className="h-72 w-full border border-charcoal overflow-hidden relative z-0">
        <MapContainer
          center={[25, 10]}
          zoom={2}
          scrollWheelZoom={false}
          className="h-full w-full"
        >
          <TileLayer
            attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>'
            url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
          />
          {markers.map((m) => (
            <CircleMarker
              key={m.id}
              center={[m.latitude, m.longitude]}
              radius={m.severity === "Critical" ? 9 : 7}
              pathOptions={{
                color: "#1A1412",
                weight: 1.5,
                fillColor: m.severity === "Critical" || m.severity === "High" ? "#E8341A" : "#330D09",
                fillOpacity: 0.85,
              }}
            >
              <Popup>
                <div className="text-xs font-sans text-charcoal space-y-1">
                  <div className="font-mono font-semibold">{m.source_ip}</div>
                  <div>{m.country || "Unknown"}</div>
                  <div className="uppercase tracking-wider font-semibold text-vermilion">
                    {m.attack_type.replace(/_/g, " ")} ({m.severity})
                  </div>
                  <div>{m.event_count} events</div>
                </div>
              </Popup>
            </CircleMarker>
          ))}
        </MapContainer>
      </div>
    </div>
  );
};
