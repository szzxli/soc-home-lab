/* Ghidra Headless Decompilation of tlv_cli_vuln_stripped */
/* Function: FUN_00401160 @ 00401160 (size=49) */

/* WARNING: Removing unreachable block (ram,0x0040117f) */
/* WARNING: Removing unreachable block (ram,0x00401189) */

void FUN_00401160(void)

{
  return;
}



/* Function: FUN_004011e0 @ 004011e0 (size=368) */

ulong FUN_004011e0(int *param_1,ulong param_2,undefined8 *param_3)

{
  ulong uVar1;
  ushort uVar2;
  ulong uVar3;
  char *pcVar4;
  long lVar5;
  ulong uVar6;
  uint uVar7;
  ushort uVar8;
  
  uVar3 = 0xffffffff;
  if (param_3 != (undefined8 *)0x0 && param_1 != (int *)0x0) {
    param_3[4] = 0;
    param_3[5] = 0;
    param_3[2] = 0;
    param_3[3] = 0;
    *param_3 = 0;
    param_3[1] = 0;
    pcVar4 = "header_truncated";
    uVar7 = 0xffffffff;
    if (6 < param_2) {
      if (*param_1 == 0x474f4c54) {
        if ((char)param_1[1] == '\x01') {
          uVar8 = *(ushort *)((long)param_1 + 5) << 8 | *(ushort *)((long)param_1 + 5) >> 8;
          if (uVar8 < 0x81) {
            if (uVar8 != 0) {
              uVar3 = 7;
              do {
                uVar1 = uVar3 + 3;
                if (param_2 < uVar1) {
                  pcVar4 = "record_header_truncated";
                  goto LAB_00401266;
                }
                uVar2 = *(ushort *)((long)param_1 + uVar3 + 1);
                uVar6 = (ulong)(ushort)(uVar2 << 8 | uVar2 >> 8);
                if (param_2 < uVar1 + uVar6) {
                  pcVar4 = "record_payload_truncated";
                  goto LAB_00401266;
                }
                if (3 < *(byte *)((long)param_1 + uVar3) - 1) {
                  pcVar4 = "unknown_record_type";
                  uVar7 = 0xfffffff7;
                  goto LAB_00401266;
                }
                lVar5 = uVar1 + (long)param_1;
                switch((uint)*(byte *)((long)param_1 + uVar3)) {
                case 1:
                  uVar3 = FUN_00401350(lVar5,uVar6);
                  break;
                case 2:
                  uVar3 = FUN_004013f0(lVar5,uVar6);
                  break;
                case 3:
                  uVar3 = FUN_00401470(lVar5,uVar6);
                  break;
                case 4:
                  uVar3 = FUN_00401590(lVar5,uVar6);
                }
                if ((int)uVar3 != 0) {
                  return uVar3;
                }
                *(short *)(param_3 + 4) = *(short *)(param_3 + 4) + 1;
                uVar8 = uVar8 - 1;
                uVar3 = uVar1 + uVar6;
              } while (uVar8 != 0);
            }
            return 0;
          }
          pcVar4 = "too_many_records";
          uVar7 = 0xfffffffc;
        }
        else {
          pcVar4 = "bad_version";
          uVar7 = 0xfffffffd;
        }
      }
      else {
        pcVar4 = "bad_magic";
        uVar7 = 0xfffffffe;
      }
    }
LAB_00401266:
    *(uint *)((long)param_3 + 0x24) = uVar7;
    param_3[5] = pcVar4;
    uVar3 = (ulong)uVar7;
  }
  return uVar3;
}



/* Function: FUN_00401350 @ 00401350 (size=152) */

undefined8 FUN_00401350(void *param_1,ushort param_2,undefined8 *param_3)

{
  ushort uVar1;
  undefined8 uVar2;
  void *__dest;
  
  if ((ushort)(param_2 - 0x100) < 0xff01) {
    *(undefined4 *)((long)param_3 + 0x24) = 0xfffffffb;
    param_3[5] = "hostname_length_invalid";
    uVar2 = 0xfffffffb;
  }
  else {
    __dest = malloc(0x40);
    if (__dest == (void *)0x0) {
      *(undefined4 *)((long)param_3 + 0x24) = 0xfffffff8;
      param_3[5] = "alloc_failed";
      uVar2 = 0xfffffff8;
    }
    else {
      memcpy(__dest,param_1,(ulong)param_2);
      uVar1 = 0x3f;
      if (param_2 < 0x3f) {
        uVar1 = param_2;
      }
      *(undefined1 *)((long)__dest + (ulong)uVar1) = 0;
      free((void *)*param_3);
      *param_3 = __dest;
      uVar2 = 0;
    }
  }
  return uVar2;
}



/* Function: FUN_004013f0 @ 004013f0 (size=120) */

undefined8 FUN_004013f0(void *param_1,uint param_2,long param_3)

{
  undefined8 uVar1;
  void *__dest;
  ulong __n;
  
  uVar1 = 0xffffffff;
  if (param_2 < 0x401) {
    __n = (ulong)(ushort)param_2;
    __dest = malloc(__n + 1);
    if (__dest == (void *)0x0) {
      *(undefined4 *)(param_3 + 0x24) = 0xfffffff8;
      *(char **)(param_3 + 0x28) = "alloc_failed";
      uVar1 = 0xfffffff8;
    }
    else {
      if ((ushort)param_2 != 0) {
        memcpy(__dest,param_1,__n);
      }
      *(undefined1 *)((long)__dest + __n) = 0;
      free(*(void **)(param_3 + 8));
      *(void **)(param_3 + 8) = __dest;
      uVar1 = 0;
    }
  }
  return uVar1;
}



/* Function: FUN_00401470 @ 00401470 (size=276) */

undefined8 FUN_00401470(ushort *param_1,int param_2,long param_3)

{
  undefined8 *puVar1;
  void *pvVar2;
  ulong uVar3;
  ushort uVar4;
  int iVar5;
  size_t __n;
  long lVar6;
  
  if ((ushort)param_2 < 2) {
    *(undefined4 *)(param_3 + 0x24) = 0xffffffff;
    *(char **)(param_3 + 0x28) = "tag_array_truncated";
    return 0xffffffff;
  }
  uVar4 = *param_1 << 8 | *param_1 >> 8;
  if (uVar4 != 0) {
    pvVar2 = malloc((ulong)((uVar4 & 0x7ff) << 5 | 0x10));
    if (pvVar2 == (void *)0x0) {
      *(undefined4 *)(param_3 + 0x24) = 0xfffffff8;
      *(char **)(param_3 + 0x28) = "alloc_failed";
      return 0xfffffff8;
    }
    param_1 = param_1 + 1;
    uVar3 = (ulong)(param_2 - 2);
    iVar5 = 1;
    lVar6 = 0;
    do {
      puVar1 = (undefined8 *)((long)pvVar2 + lVar6 + 0x10);
      *puVar1 = 0;
      puVar1[1] = 0;
      *(undefined8 *)((long)pvVar2 + lVar6) = 0;
      ((undefined8 *)((long)pvVar2 + lVar6))[1] = 0;
      if (uVar3 == 0) {
        uVar3 = 0;
      }
      else {
        __n = 0x1b;
        if (uVar3 < 0x1b) {
          __n = uVar3;
        }
        memcpy((void *)((long)pvVar2 + lVar6),param_1,__n);
        param_1 = (ushort *)((long)param_1 + __n);
        uVar3 = uVar3 - __n;
      }
      *(int *)((long)pvVar2 + lVar6 + 0x1c) = iVar5;
      lVar6 = lVar6 + 0x20;
      iVar5 = iVar5 + 1;
    } while ((ulong)uVar4 << 5 != lVar6);
    free(*(void **)(param_3 + 0x10));
    *(void **)(param_3 + 0x10) = pvVar2;
    *(ushort *)(param_3 + 0x18) = uVar4;
  }
  return 0;
}



/* Function: FUN_00401590 @ 00401590 (size=411) */

undefined8 FUN_00401590(byte *param_1,ushort param_2,long param_3)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  ulong uVar4;
  ulong uVar5;
  ulong uVar6;
  uint uVar7;
  long lVar8;
  ulong uVar9;
  
  if (param_2 < 3) {
    *(undefined4 *)(param_3 + 0x24) = 0xffffffff;
    *(char **)(param_3 + 0x28) = "kv_header_truncated";
    return 0xffffffff;
  }
  bVar1 = *param_1;
  uVar4 = (ulong)bVar1;
  bVar2 = param_1[1];
  bVar3 = param_1[2];
  uVar7 = *(uint *)(param_3 + 0x1c);
  if (uVar4 != 0) {
    uVar9 = (ulong)(bVar1 & 3);
    if (bVar1 < 4) {
      uVar5 = 0;
    }
    else {
      uVar5 = 0;
      do {
        uVar7 = (uint)param_1[uVar5 + 6] ^
                ((uint)param_1[uVar5 + 5] ^
                ((uint)param_1[uVar5 + 4] ^ ((uint)param_1[uVar5 + 3] ^ uVar7 * 0x1f) * 0x1f) * 0x1f
                ) * 0x1f;
        uVar5 = uVar5 + 4;
      } while ((bVar1 & 0xfffffffc) != uVar5);
    }
    if (uVar9 != 0) {
      uVar6 = 0;
      do {
        uVar7 = (uint)param_1[uVar6 + uVar5 + 3] ^ uVar7 * 0x1f;
        uVar6 = uVar6 + 1;
      } while (uVar9 != uVar6);
    }
  }
  if (CONCAT11(bVar2,bVar3) != 0) {
    uVar9 = (ulong)(bVar3 & 3);
    if ((ulong)CONCAT11(bVar2,bVar3) - 1 < 3) {
      lVar8 = 0;
    }
    else {
      lVar8 = 0;
      do {
        uVar7 = (uint)param_1[lVar8 + uVar4 + 6] ^
                ((uint)param_1[lVar8 + uVar4 + 5] ^
                ((uint)param_1[lVar8 + uVar4 + 4] ^
                ((uint)param_1[lVar8 + uVar4 + 3] ^ uVar7 * 0x1f) * 0x1f) * 0x1f) * 0x1f;
        lVar8 = lVar8 + 4;
      } while (CONCAT11(bVar2,bVar3) - uVar9 != lVar8);
    }
    if (uVar9 != 0) {
      uVar5 = 0;
      do {
        uVar7 = (uint)param_1[uVar5 + lVar8 + uVar4 + 3] ^ uVar7 * 0x1f;
        uVar5 = uVar5 + 1;
      } while (uVar9 != uVar5);
    }
  }
  *(uint *)(param_3 + 0x1c) = uVar7;
  return 0;
}



/* Function: FUN_00401730 @ 00401730 (size=54) */

void FUN_00401730(undefined8 *param_1)

{
  if (param_1 != (undefined8 *)0x0) {
    free((void *)*param_1);
    free((void *)param_1[1]);
    free((void *)param_1[2]);
    param_1[4] = 0;
    param_1[5] = 0;
    param_1[2] = 0;
    param_1[3] = 0;
    *param_1 = 0;
    param_1[1] = 0;
  }
  return;
}



