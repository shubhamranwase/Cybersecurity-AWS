import { useEffect, useRef, useState } from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Cell,
} from 'recharts';
import { getSeverityLabel, SEVERITY_COLORS, SEVERITY_ORDER } from '../utils/severity';

function CustomTooltip({ active, payload, label }) {
  if (!active || !payload || !payload.length) return null;
  const count = payload[0].value;
  return (
    <div className="chart-tooltip">
      <span className="chart-tooltip__label">{label}</span>
      <span className="chart-tooltip__value">
        {count} {count === 1 ? 'finding' : 'findings'}
      </span>
    </div>
  );
}

export default function ThreatChart({ findings }) {
  const canvasRef = useRef(null);
  const [size, setSize] = useState({ width: 0, height: 0 });

  useEffect(() => {
    const el = canvasRef.current;
    if (!el) return undefined;

    const updateSize = () => {
      const rect = el.getBoundingClientRect();
      const width = Math.floor(rect.width);
      const height = Math.floor(rect.height);
      setSize((prev) =>
        prev.width === width && prev.height === height ? prev : { width, height }
      );
    };

    updateSize();
    let timerId;
    const observer = new ResizeObserver(() => {
      clearTimeout(timerId);
      timerId = setTimeout(updateSize, 100);
    });
    observer.observe(el);
    return () => {
      clearTimeout(timerId);
      observer.disconnect();
    };
  }, []);

  const counts = findings.reduce((acc, f) => {
    const label = getSeverityLabel(f.severity);
    acc[label] = (acc[label] || 0) + 1;
    return acc;
  }, {});

  const data = SEVERITY_ORDER.map((level) => ({
    name: level,
    value: counts[level] || 0,
  }));

  const total = findings.length;
  const maxVal = Math.max(...data.map((d) => d.value), 1);
  const integerTicks =
    maxVal <= 5 ? Array.from({ length: maxVal + 1 }, (_, i) => i) : undefined;

  return (
    <div className="chart-container">
      <div className="chart-canvas" ref={canvasRef}>
        {size.width > 0 && size.height > 0 && (
          <BarChart
            width={size.width}
            height={size.height}
            data={data}
            margin={{ top: 8, right: 8, left: -22, bottom: 0 }}
          >
            <CartesianGrid strokeDasharray="3 3" stroke="#1e2736" vertical={false} />
            <XAxis
              dataKey="name"
              interval={0}
              stroke="#65748b"
              tick={{
                fill: '#9aa8bd',
                fontSize: size.width < 340 ? 10 : 11,
                fontFamily: 'JetBrains Mono, monospace',
              }}
              axisLine={{ stroke: '#1e2736' }}
              tickLine={false}
            />
            <YAxis
              allowDecimals={false}
              domain={[0, maxVal]}
              ticks={integerTicks}
              tickCount={integerTicks ? integerTicks.length : 5}
              stroke="#65748b"
              tick={{ fill: '#9aa8bd', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip
              content={<CustomTooltip />}
              cursor={{ fill: 'rgba(59, 130, 246, 0.08)' }}
            />
            <Bar dataKey="value" radius={[4, 4, 0, 0]} maxBarSize={48}>
              {data.map((entry) => (
                <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name]} />
              ))}
            </Bar>
          </BarChart>
        )}
      </div>

      <div className="chart-legend">
        {data.map((item) => {
          const pct = total > 0 ? Math.round((item.value / total) * 100) : 0;
          return (
            <div key={item.name} className="chart-legend__item">
              <span
                className="chart-legend__swatch"
                style={{ backgroundColor: SEVERITY_COLORS[item.name] }}
              />
              <span className="chart-legend__name">{item.name}</span>
              <span className="chart-legend__stat">
                {item.value} ({pct}%)
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
