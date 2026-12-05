import { useEffect, useRef } from 'react';
import { useFrame, useThree } from '@react-three/fiber';
import * as THREE from 'three';

const WORLD_UP = new THREE.Vector3(0, 1, 0);

export function FlyControls() {
  const { camera, gl } = useThree();
  const keys = useRef({
    w: false,
    a: false,
    s: false,
    d: false,
    q: false,
    e: false,
    arrowUp: false,
    arrowDown: false,
    arrowLeft: false,
    arrowRight: false,
  });
  const dragging = useRef(false);
  const lastPointer = useRef({ x: 0, y: 0 });
  const moveSpeed = 6.0;
  const rotSpeed = 1.8;

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (
        e.target instanceof HTMLInputElement ||
        e.target instanceof HTMLSelectElement
      ) {
        return;
      }
      switch (e.key.toLowerCase()) {
        case 'w':
          keys.current.w = true;
          break;
        case 'a':
          keys.current.a = true;
          break;
        case 's':
          keys.current.s = true;
          break;
        case 'd':
          keys.current.d = true;
          break;
        case 'q':
          keys.current.q = true;
          break;
        case 'e':
          keys.current.e = true;
          break;
        case 'arrowup':
          keys.current.arrowUp = true;
          break;
        case 'arrowdown':
          keys.current.arrowDown = true;
          break;
        case 'arrowleft':
          keys.current.arrowLeft = true;
          break;
        case 'arrowright':
          keys.current.arrowRight = true;
          break;
      }
    };

    const handleKeyUp = (e: KeyboardEvent) => {
      switch (e.key.toLowerCase()) {
        case 'w':
          keys.current.w = false;
          break;
        case 'a':
          keys.current.a = false;
          break;
        case 's':
          keys.current.s = false;
          break;
        case 'd':
          keys.current.d = false;
          break;
        case 'q':
          keys.current.q = false;
          break;
        case 'e':
          keys.current.e = false;
          break;
        case 'arrowup':
          keys.current.arrowUp = false;
          break;
        case 'arrowdown':
          keys.current.arrowDown = false;
          break;
        case 'arrowleft':
          keys.current.arrowLeft = false;
          break;
        case 'arrowright':
          keys.current.arrowRight = false;
          break;
      }
    };

    const dom = gl.domElement;
    const onPointerDown = (e: PointerEvent) => {
      dragging.current = true;
      lastPointer.current = { x: e.clientX, y: e.clientY };
    };
    const onPointerMove = (e: PointerEvent) => {
      if (!dragging.current) return;
      const dx = e.clientX - lastPointer.current.x;
      const dy = e.clientY - lastPointer.current.y;
      lastPointer.current = { x: e.clientX, y: e.clientY };
      camera.rotateOnWorldAxis(WORLD_UP, -dx * 0.004);
      camera.rotateX(-dy * 0.004);
    };
    const onPointerUp = () => {
      dragging.current = false;
    };
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const forward = new THREE.Vector3(0, 0, -1).applyQuaternion(camera.quaternion);
      camera.position.addScaledVector(forward, -e.deltaY * 0.005);
    };

    window.addEventListener('keydown', handleKeyDown);
    window.addEventListener('keyup', handleKeyUp);
    dom.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('pointermove', onPointerMove);
    window.addEventListener('pointerup', onPointerUp);
    dom.addEventListener('wheel', onWheel, { passive: false });

    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('keyup', handleKeyUp);
      dom.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('pointermove', onPointerMove);
      window.removeEventListener('pointerup', onPointerUp);
      dom.removeEventListener('wheel', onWheel);
    };
  }, [camera, gl]);

  useFrame((_, delta) => {
    const dt = Math.min(delta, 0.05);
    const forward = new THREE.Vector3(0, 0, -1).applyQuaternion(camera.quaternion);
    const right = new THREE.Vector3(1, 0, 0).applyQuaternion(camera.quaternion);

    if (keys.current.w) camera.position.addScaledVector(forward, moveSpeed * dt);
    if (keys.current.s) camera.position.addScaledVector(forward, -moveSpeed * dt);
    if (keys.current.a) camera.position.addScaledVector(right, -moveSpeed * dt);
    if (keys.current.d) camera.position.addScaledVector(right, moveSpeed * dt);
    if (keys.current.q) camera.position.y -= moveSpeed * dt;
    if (keys.current.e) camera.position.y += moveSpeed * dt;

    if (keys.current.arrowUp) camera.rotateX(rotSpeed * dt);
    if (keys.current.arrowDown) camera.rotateX(-rotSpeed * dt);
    if (keys.current.arrowLeft) camera.rotateOnWorldAxis(WORLD_UP, rotSpeed * dt);
    if (keys.current.arrowRight) camera.rotateOnWorldAxis(WORLD_UP, -rotSpeed * dt);
  });

  return null;
}
