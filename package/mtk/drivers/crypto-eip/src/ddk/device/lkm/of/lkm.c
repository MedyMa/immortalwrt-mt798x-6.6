/* lkm.c
 *
 * Linux Kernel Module implementation for Platform device drivers
 *
 */

/*****************************************************************************
* Copyright (c) 2016-2020 by Rambus, Inc. and/or its subsidiaries.
*
* This program is free software: you can redistribute it and/or modify
* it under the terms of the GNU General Public License as published by
* the Free Software Foundation, either version 2 of the License, or
* any later version.
*
* This program is distributed in the hope that it will be useful,
* but WITHOUT ANY WARRANTY; without even the implied warranty of
* MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
* GNU General Public License for more details.
*
* You should have received a copy of the GNU General Public License
* along with this program. If not, see <http://www.gnu.org/licenses/>.
*****************************************************************************/

/*----------------------------------------------------------------------------
 * This module implements (provides) the following interface(s):
 */

// Linux Kernel Module interface
#include "lkm.h"


/*----------------------------------------------------------------------------
 * This module uses (requires) the following interface(s):
 */

// Default configuration
#include "c_lkm.h"

// Driver Framework Basic Definitions API
#include "basic_defs.h"             // uint32_t, NULL, inline, bool,
                                    // IDENTIFIER_NOT_USED

// Driver Framework C Run-Time Library API
#include "clib.h"                   // memcmp

// Logging API
#undef LOG_SEVERITY_MAX
#define LOG_SEVERITY_MAX  LKM_LOG_SEVERITY
#include "log.h"                    // LOG_*

// Linux Kernel API
#include <linux/types.h>            // phys_addr_t, resource_size_t
#include <linux/version.h>          // LINUX_VERSION_CODE, KERNEL_VERSION
#include <linux/device.h>           // struct device
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/platform_device.h>  // platform_*,
#include <linux/of_platform.h>      // of_*,
#include <asm/io.h>                 // ioremap, iounmap
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/moduleparam.h>
#include <linux/clk.h>              // clk_*
#include <linux/of.h>
#include <linux/platform_device.h>


/*----------------------------------------------------------------------------
 * Definitions and macros
 */


// LKM PCI implementation administration data
typedef struct
{
    // declarations native to Linux kernel
    struct platform_device * Platform_Device_p;

    // virtual address returned by ioremap()
    uint32_t __iomem * MappedBaseAddr_p;

    // physical address passed to ioremap()
    phys_addr_t PhysBaseAddr;

    // Platform device driver data
    struct platform_driver Platform_Driver;

    // Device resource (IO space) identifier
    int ResId;

    // Device resource size in bytes
    resource_size_t ResByteCount;

    // Device virtual IRQ number
    int VirtIrqNr [LKM_PLATFORM_IRQ_COUNT];

    bool fRetainMap;

    // Initialization flag, true - initialized, otherwise - false
    bool fInitialized;

} LKM_Admin_t;


/*----------------------------------------------------------------------------
 * Local variables
 */
static const struct of_device_id LKM_DT_IDTable[] =
{
    { .compatible = LKM_PLATFORM_DEVICE_NAME, },
    { },
};

// LKM administration data
static LKM_Admin_t LKM_Admin;


/*----------------------------------------------------------------------------
 * LKM_Probe
 */
static int
LKM_Probe(
        struct platform_device * Platform_Device_p)
{
    LKM_Admin_t *p = &LKM_Admin;
    struct platform_device *pdev = Platform_Device_p;
    struct resource *res;
    struct clk *clk;
    void __iomem *base = NULL;
    int irq[LKM_PLATFORM_IRQ_COUNT], i, j;

    if (!pdev || !of_device_is_compatible(pdev->dev.of_node, LKM_PLATFORM_DEVICE_NAME))
        return -ENODEV;
    if (p->Platform_Device_p)
        return -EBUSY;

    res = platform_get_resource(pdev, IORESOURCE_MEM, p->ResId);
    /* Cover clock controls and the DDK BOARD_CTRL window through 0x102fff. */
    if (!res || res->end < res->start || resource_size(res) < 0x103000)
        return -EINVAL;
    if (p->fRetainMap)
    {
        base = devm_ioremap_resource(&pdev->dev, res);
        if (IS_ERR(base))
            return PTR_ERR(base);
    }

    clk = devm_clk_get_optional_enabled(&pdev->dev, NULL);
    if (IS_ERR(clk))
        return PTR_ERR(clk);

    for (i = 0; i < LKM_PLATFORM_IRQ_COUNT; i++)
    {
        int index = LKM_PLATFORM_IRQ_COUNT > 1 ? i : LKM_PLATFORM_IRQ_IDX;

        irq[i] = platform_get_irq(pdev, index);
        if (irq[i] <= 0)
            return irq[i] ?: -EINVAL;
        /* All handlers share a dev_id, so each ring needs a distinct IRQ. */
        for (j = 0; j < i; j++)
            if (irq[j] == irq[i])
                return -EINVAL;
    }

    /* Driver registration alone does not imply successful device binding.
     * Publish only after all resources are ready. Devres unwinds failures. */
    p->PhysBaseAddr = res->start;
    p->ResByteCount = resource_size(res);
    p->MappedBaseAddr_p = base;
    memcpy(p->VirtIrqNr, irq, sizeof(irq));
    p->Platform_Device_p = pdev;
    return 0;
}


/*----------------------------------------------------------------------------
 * LKM_Remove
 */

static void
LKM_Remove_new(
        struct platform_device * Platform_Device_p)
{
    LKM_Admin_t * p = &LKM_Admin;

    if (p->Platform_Device_p != Platform_Device_p)
        return;

    p->Platform_Device_p = NULL;
    p->MappedBaseAddr_p = NULL;
    p->PhysBaseAddr = 0;
    p->ResByteCount = 0;
    memset(p->VirtIrqNr, 0, sizeof(p->VirtIrqNr));
}

#if KERNEL_VERSION(6, 1, 30) > LINUX_VERSION_CODE
static int
LKM_Remove(
	struct platform_device * Platform_Device_p)
{
	LKM_Remove_new(Platform_Device_p);

	return 0;
}
#endif

/*-----------------------------------------------------------------------------
 * LKM_Init
 */
int
LKM_Init(
        LKM_Init_t * const InitData_p)
{
    int Status;
    LKM_Admin_t * p = &LKM_Admin;

    LOG_INFO(LKM_LOG_PREFIX "%s: entered\n", __func__);

    // Check input parameters
    if(InitData_p == NULL)
    {
        LOG_CRIT(LKM_LOG_PREFIX "%s: failed, missing init data\n", __func__);
        return -1;
    }

    if (p->fInitialized)
    {
        LOG_CRIT(LKM_LOG_PREFIX "%s: failed, already initialized\n", __func__);
        return -2;
    }

    // Fill in PCI device driver data
    p->fRetainMap                    = InitData_p->fRetainMap;
    p->ResId                         = InitData_p->ResId; // not used

    p->Platform_Driver.probe         = LKM_Probe;
#if KERNEL_VERSION(6, 1, 30) > LINUX_VERSION_CODE
	// Only .remove(int) is supported
	p->Platform_Driver.remove = LKM_Remove;
#elif KERNEL_VERSION(6, 13, 0) > LINUX_VERSION_CODE
	// Both remove(int) and remove_new(void) are supported, use the new one
	p->Platform_Driver.remove_new = LKM_Remove_new;
#else
	// Only .remove(void) is supported
	p->Platform_Driver.remove = LKM_Remove_new;
#endif
    p->Platform_Driver.driver.name            = InitData_p->DriverName_p;
    p->Platform_Driver.driver.owner           = THIS_MODULE;
    p->Platform_Driver.driver.probe_type = PROBE_FORCE_SYNCHRONOUS;
    p->Platform_Driver.prevent_deferred_probe = true;
    p->Platform_Driver.driver.suppress_bind_attrs = true;
    p->Platform_Driver.driver.pm              = InitData_p->PM_p;
    p->Platform_Driver.driver.of_match_table  = LKM_DT_IDTable;

    // Exported under GPL
    Status = platform_driver_register(&p->Platform_Driver);
    if (Status < 0)
    {
        LOG_CRIT(LKM_LOG_PREFIX
                 "%s: failed to register platform device driver\n",
                 __func__);
        return -3;
    }

    if (p->Platform_Device_p == NULL)
    {
        LOG_CRIT(LKM_LOG_PREFIX "%s: failed, no device detected\n", __func__);
        platform_driver_unregister(&p->Platform_Driver);
        return -4;
    }

    // if provided, CustomInitData_p points to an "int"
    // we return a pointer to the arrays of irq numbers
    InitData_p->CustomInitData_p = p->VirtIrqNr;

    p->fInitialized = true;

    LOG_INFO(LKM_LOG_PREFIX "%s: left\n", __func__);

    return 0; // success
}


/*-----------------------------------------------------------------------------
 * LKM_Uninit
 */
void
LKM_Uninit(void)
{
    LKM_Admin_t * p = &LKM_Admin;

    LOG_INFO(LKM_LOG_PREFIX "%s: entered\n", __func__);

    if (!p->fInitialized)
    {
        LOG_CRIT(LKM_LOG_PREFIX "%s: failed, not initialized yet\n", __func__);
        return;
    }

    LOG_INFO(LKM_LOG_PREFIX
             "%s: calling platform_driver_unregister\n",
             __func__);

    platform_driver_unregister(&p->Platform_Driver);

    ZEROINIT(LKM_Admin); //p->fInitialized = false;

    LOG_INFO(LKM_LOG_PREFIX "%s: left\n", __func__);
}


/*-----------------------------------------------------------------------------
 * LKM_DeviceGeneric_Get
 */
void *
LKM_DeviceGeneric_Get(void)
{
    LKM_Admin_t * p = &LKM_Admin;

    return &p->Platform_Device_p->dev;
}


/*-----------------------------------------------------------------------------
 * LKM_DeviceSpecific_Get
 */
void *
LKM_DeviceSpecific_Get(void)
{
    LKM_Admin_t * p = &LKM_Admin;

    return p->Platform_Device_p;
}


/*-----------------------------------------------------------------------------
 * LKM_PhysBaseAddr_Get
 */
void *
LKM_PhysBaseAddr_Get(void)
{
    LKM_Admin_t * p = &LKM_Admin;

    return (void*)p->PhysBaseAddr;
}


/*-----------------------------------------------------------------------------
 * LKM_MappedBaseAddr_Get
 */
void __iomem *
LKM_MappedBaseAddr_Get(void)
{
    LKM_Admin_t * p = &LKM_Admin;

    return p->MappedBaseAddr_p;
}


/* end of file lkm.c */
